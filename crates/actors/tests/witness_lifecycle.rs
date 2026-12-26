//! Witness lifecycle, causal escrow wake, read-only KEL pagination, gap-free topic catch-up,
//! and adversarial torture tests:
//! - Sharp Edge #1: `KelEntity` <-> `ReceiptStore` Rule A supersession race (delayed receipt A
//!   cannot clobber superseding receipt B);
//! - Zero-polling causal escrow wake for both out-of-order `sn = 2` and delegated `dip`;
//! - Sharp Edge #3: Global escrow cap defense against throwaway attacker AIDs + live TTL sweep;
//! - Read-only `WitnessIngress::query_kel_range` (`OperationMutability::ReadOnly`) pagination;
//! - `.with_stash()` gap-free `TopicReplayCompleteness::Page` catch-up without gaps or duplicates.

mod kel_fixtures;

use std::error::Error;
use std::future::Future;
use std::num::{NonZeroU32, NonZeroUsize};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use bombay::MailboxCapacity;
use bombay::actors::external::{Outcome, Service};
use bombay::behavior::OwnedItem;
use bombay::durable::{Entities, StoreConfig};
use bombay::prelude::*;
use bombay::remote::{OperationMutability, TopicReplayCompleteness};
use cesr::core::indexer::code::IndexMode;
use kel_fixtures::{
    RotationSpec, WitnessSet, controller_key, delegated_inception, digest_seal, event_seal,
    inception, interaction, rotation, signed_frame, signed_frame_at, subject_of, witness_key,
    witness_pair,
};
use mnesis_inmemory::InMemoryStore;
use mnesis_store::Store;
use selo_actors::{
    AnnounceWitnessReceipt, ClockFault, EscrowDrainer, EscrowLimits, EscrowParkRefusal,
    GapFreeTopicCatchUp, InMemoryEscrowStore, InMemoryEscrowTable, InMemoryReceiptStore,
    InMemoryReceiptTable, KelCborCodec, KelCommitGate, KelEntity, KelEventLimit, KelReadHandle,
    PlaceReceipt, PublishingWitnessReceipting, ReadReceipt, ReceiptCoordinate, ReceiptLookup,
    ResolveControllerKeyState, SequencedTopicEvent, SoftwareWitnessSigner, StoreFault,
    StoreInstant, SupersedeReceipt, SweepExpiredEscrow, TopicCatchUpPhase, WitnessActor,
    WitnessAdmissionPolicy, WitnessCommitTerms, WitnessIngress, WitnessKelEvent, WitnessKelQuery,
    WitnessQueryWorker, WitnessQuorumKeyStates, WitnessQuorumMember, WitnessReceipting,
    WitnessTicket, WitnessedKelEvent, WitnessingRefusal,
};
use selo_bombay::{
    EscrowCause, KelRangeLimit, KelRangeQuery, RangeCompleteness, WITNESS_PROTOCOL, WitnessAck,
    WitnessReceipted, WitnessRefusal,
};
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use tokio::sync::Notify;
use tokio::time::timeout;

type TestOutcome = Result<(), Box<dyn Error>>;
type StopFn = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = TestOutcome>>>>;

const T0: StoreInstant = StoreInstant::from_unix_millis(1_700_000_000_000);

async fn within<Work: Future>(work: Work) -> Result<Work::Output, Box<dyn Error>> {
    Ok(timeout(Duration::from_secs(10), work).await?)
}

async fn run_service<S, Op, U>(service: &mut S, op: Op) -> Outcome<Op, U>
where
    S: Service<Op, U>,
    Op: OwnedItem,
{
    S::run(service.prepare(), op).await
}

fn fixed_clock() -> Result<StoreInstant, ClockFault> {
    StoreInstant::at(UNIX_EPOCH + Duration::from_millis(T0.unix_millis()))
}

#[derive(Default)]
struct ReceiptNoticeLog {
    notices: Vec<WitnessReceipted>,
}

#[bombay::actor]
impl ReceiptNoticeLog {
    fn record(&mut self, notice: WitnessReceipted) {
        self.notices.push(notice);
    }

    fn notices(&self) -> Vec<WitnessReceipted> {
        self.notices.clone()
    }
}

#[derive(Clone)]
struct NoticeRecorder {
    log: ActorRef<ReceiptNoticeLog>,
}

impl Service<AnnounceWitnessReceipt, StoreFault> for NoticeRecorder {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        recorder: Self,
        operation: AnnounceWitnessReceipt,
    ) -> Outcome<AnnounceWitnessReceipt, StoreFault> {
        match recorder.log.record(operation.notice.clone()).await {
            Ok(()) => Outcome::Completed(()),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

/// Receipt store wrapper that pauses `PlaceReceipt` for one target `EventSaid` so a concurrent
/// Rule A superseding recovery can commit and store its receipt first (Sharp Edge #1).
#[derive(Clone)]
struct StallingReceiptStore {
    inner: InMemoryReceiptStore,
    stall_event: EventSaid,
    stalled: Arc<Notify>,
    release: Arc<Notify>,
    hit_once: Arc<AtomicBool>,
}

impl Service<PlaceReceipt, StoreFault> for StallingReceiptStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(mut store: Self, operation: PlaceReceipt) -> Outcome<PlaceReceipt, StoreFault> {
        if operation.coordinate.event_said == store.stall_event
            && !store.hit_once.swap(true, Ordering::AcqRel)
        {
            store.stalled.notify_one();
            store.release.notified().await;
        }
        run_service(&mut store.inner, operation).await
    }
}

impl Service<SupersedeReceipt, StoreFault> for StallingReceiptStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut store: Self,
        operation: SupersedeReceipt,
    ) -> Outcome<SupersedeReceipt, StoreFault> {
        run_service(&mut store.inner, operation).await
    }
}

struct WitnessTables {
    logs: Entities<KelEntity, InMemoryStore, KelCborCodec>,
    receipts: InMemoryReceiptStore,
    escrow: InMemoryEscrowStore,
    notices: ActorRef<ReceiptNoticeLog>,
    stop: StopFn,
}

impl WitnessTables {
    async fn start(limits: EscrowLimits) -> Result<Self, Box<dyn Error>> {
        let store_cfg =
            StoreConfig::new(Store::new(InMemoryStore::new())).codec(KelCborCodec::default());
        let app = within(
            App::new()
                .store(store_cfg)
                .actor(KelEntity)
                .actor(InMemoryReceiptTable::default().stop_on_shutdown())
                .actor(InMemoryEscrowTable::new(limits).stop_on_shutdown())
                .actor(ReceiptNoticeLog::default())
                .start(),
        )
        .await??;
        let logs = app.entities::<KelEntity, _>();
        let receipts = InMemoryReceiptStore::new(
            app.endpoint::<StopOnShutdown<InMemoryReceiptTable>, _>()
                .ok_or("receipt table missing")?,
        );
        let escrow = InMemoryEscrowStore::new(
            app.endpoint::<StopOnShutdown<InMemoryEscrowTable>, _>()
                .ok_or("escrow table missing")?,
        );
        let notices = app.actor::<ReceiptNoticeLog, _>();
        Ok(Self {
            logs,
            receipts,
            escrow,
            notices,
            stop: Box::new(move || {
                Box::pin(async move {
                    within(app.shutdown()).await??;
                    Ok(())
                })
            }),
        })
    }

    async fn shutdown(self) -> TestOutcome {
        (self.stop)().await
    }
}

fn default_limits() -> Result<EscrowLimits, Box<dyn Error>> {
    Ok(EscrowLimits {
        per_controller: NonZeroU32::new(8).ok_or("nz")?,
        total: NonZeroU32::new(32).ok_or("nz")?,
        time_to_live: Duration::from_secs(60),
    })
}

struct SupersedingFixtures {
    subject: ControllerAid,
    icp_frame: CesrFrame,
    ixn_a_frame: CesrFrame,
    rot_b_frame: CesrFrame,
    ixn_a_said: EventSaid,
    rot_b_said: EventSaid,
}

fn build_superseding_fixtures(witness_seed: u8) -> Result<SupersedingFixtures, Box<dyn Error>> {
    let witness = witness_key(witness_seed)?;
    let (k0, k1, k2) = (controller_key(2)?, controller_key(3)?, controller_key(4)?);
    let icp = inception(&k0, &k1, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let ixn_a = interaction(&icp, &subject, 1, vec![digest_seal(&[10])?])?;
    let rot_b = rotation(RotationSpec {
        subject: &subject,
        prior: icp.said(),
        sn: 1,
        revealed: &k1,
        next: &k2,
        prior_witnesses: vec![witness.prefix()],
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    Ok(SupersedingFixtures {
        subject,
        icp_frame: signed_frame(&icp, &k0, &[])?,
        ixn_a_frame: signed_frame(&ixn_a, &k0, &[])?,
        rot_b_frame: signed_frame(&rot_b, &k1, &[])?,
        ixn_a_said: EventSaid::new(ixn_a.said().clone()),
        rot_b_said: EventSaid::new(rot_b.said().clone()),
    })
}

struct CausalFixtures {
    parent_aid: ControllerAid,
    child_aid: ControllerAid,
    icp_frame: CesrFrame,
    anchor_frame: CesrFrame,
    ixn2_frame: CesrFrame,
    ixn2_said: EventSaid,
    dip_frame: CesrFrame,
    dip_said: EventSaid,
}

fn build_causal_fixtures(witness_seed: u8) -> Result<CausalFixtures, Box<dyn Error>> {
    let witness = witness_key(witness_seed)?;
    let (k0, k1) = (controller_key(11)?, controller_key(12)?);
    let (child_k0, child_k1) = (controller_key(13)?, controller_key(14)?);
    let icp = inception(&k0, &k1, WitnessSet::of(&[&witness], 1))?;
    let parent_aid = subject_of(&icp);
    let dip = delegated_inception(
        &parent_aid,
        &child_k0,
        &child_k1,
        WitnessSet::of(&[&witness], 1),
    )?;
    let child_aid = subject_of(&dip);
    let anchor = interaction(&icp, &parent_aid, 1, vec![event_seal(&dip, &child_aid, 0)])?;
    let ixn2 = interaction(&anchor, &parent_aid, 2, vec![digest_seal(&[22])?])?;
    Ok(CausalFixtures {
        parent_aid,
        child_aid,
        icp_frame: signed_frame(&icp, &k0, &[])?,
        anchor_frame: signed_frame(&anchor, &k0, &[])?,
        ixn2_frame: signed_frame(&ixn2, &k0, &[])?,
        ixn2_said: EventSaid::new(ixn2.said().clone()),
        dip_frame: signed_frame(&dip, &child_k0, &[])?,
        dip_said: EventSaid::new(dip.said().clone()),
    })
}

async fn assert_receipt_present(
    receipts: &mut InMemoryReceiptStore,
    subject: ControllerAid,
    sn: u128,
    event_said: EventSaid,
) -> Result<CesrFrame, Box<dyn Error>> {
    let out = run_service(
        receipts,
        ReadReceipt {
            coordinate: ReceiptCoordinate {
                subject,
                sn: SequenceNo::new(sn),
                event_said,
            },
        },
    )
    .await;
    match out {
        Outcome::Completed(ReceiptLookup::Present { receipt }) => Ok(receipt),
        Outcome::Completed(_) | Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
            Err("expected receipt present in ReceiptStore".into())
        }
    }
}

#[test]
fn witness_ingress_exposes_read_only_query_kel_range() {
    assert_eq!(
        <WitnessIngress as bombay::remote::RemoteProtocol>::PROTOCOL,
        WITNESS_PROTOCOL
    );
    assert_eq!(
        <WitnessIngress as bombay::remote::RemoteProtocol>::operation_mutability("query_kel_range"),
        Some(OperationMutability::ReadOnly)
    );
    assert_eq!(
        <WitnessIngress as bombay::remote::RemoteProtocol>::operation_mutability("submit"),
        Some(OperationMutability::Mutating)
    );
}

#[tokio::test]
async fn delayed_receipt_from_superseded_event_cannot_clobber_superseding_receipt() -> TestOutcome {
    let witness = witness_key(1)?;
    let fx = build_superseding_fixtures(1)?;
    let tables = WitnessTables::start(default_limits()?).await?;
    let stalled = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let receipting = WitnessReceipting {
        gate: KelCommitGate::new(
            tables.logs.clone(),
            WitnessCommitTerms {
                witness: witness.aid.clone(),
                admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
                event_limit: KelEventLimit::new(NonZeroU32::MAX),
            },
        ),
        signer: SoftwareWitnessSigner::new(witness_pair(1)?)?,
        receipts: StallingReceiptStore {
            inner: tables.receipts.clone(),
            stall_event: fx.ixn_a_said,
            stalled: Arc::clone(&stalled),
            release: Arc::clone(&release),
            hit_once: Arc::new(AtomicBool::new(false)),
        },
        escrow: tables.escrow.clone(),
    };
    let capacity = MailboxCapacity::new(8)?;
    let witness_app = Box::pin(within(
        App::new()
            .mailbox_capacity(capacity)
            .actor(
                WitnessActor::new(capacity)
                    .stop_on_shutdown()
                    .with_interpreter(move || receipting.clone()),
            )
            .actor_with(|ctx| {
                WitnessIngress::new(ctx.actor::<StopOnShutdown<WitnessActor>, _>(), fixed_clock)
            })
            .start(),
    ))
    .await??;
    let ingress = witness_app.actor::<WitnessIngress, _>();

    assert!(matches!(
        within(ingress.submit(fx.icp_frame)).await??,
        Ok(WitnessAck::Receipted { .. })
    ));

    // Start Event A (ixn at sn=1); it commits & signs, then stalls before PlaceReceipt.
    let ingress_a = ingress.clone();
    let task_a = tokio::spawn(async move { ingress_a.submit(fx.ixn_a_frame).await });
    within(stalled.notified()).await?;

    // Concurrently submit Event B (Rule A superseding rot at sn=1); it commits & writes receipt B.
    let b_receipt = match within(ingress.submit(fx.rot_b_frame)).await?? {
        Ok(WitnessAck::Receipted { receipt }) => receipt,
        other => return Err(format!("expected Event B receipted, got {other:?}").into()),
    };

    // Release Event A's delayed PlaceReceipt; A MUST NOT clobber B's receipt!
    release.notify_one();
    assert_eq!(
        within(task_a).await???,
        Err(WitnessRefusal::Duplicitous {
            recorded: fx.rot_b_said.clone(),
        })
    );
    let mut reader = tables.receipts.clone();
    let kept = assert_receipt_present(&mut reader, fx.subject, 1, fx.rot_b_said).await?;
    assert_eq!(kept, b_receipt);

    within(witness_app.shutdown()).await??;
    tables.shutdown().await
}

#[tokio::test]
async fn causal_escrow_wake_drains_out_of_order_and_delegated_events_and_serves_kel_pages()
-> TestOutcome {
    let witness = witness_key(10)?;
    let fx = build_causal_fixtures(10)?;
    let tables = WitnessTables::start(default_limits()?).await?;
    let read_handle = KelReadHandle::new(tables.logs.clone(), witness.aid.clone());
    let base_receipting = WitnessReceipting {
        gate: KelCommitGate::new(
            tables.logs.clone(),
            WitnessCommitTerms {
                witness: witness.aid.clone(),
                admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
                event_limit: KelEventLimit::new(NonZeroU32::MAX),
            },
        ),
        signer: SoftwareWitnessSigner::new(witness_pair(10)?)?,
        receipts: tables.receipts.clone(),
        escrow: tables.escrow.clone(),
    };
    let notices = NoticeRecorder {
        log: tables.notices.clone(),
    };
    let publishing = PublishingWitnessReceipting {
        inner: base_receipting.clone(),
        witness: witness.aid.clone(),
        receipt_announcements: notices.clone(),
        escrow_wake: EscrowDrainer {
            escrow: tables.escrow.clone(),
            witness: base_receipting,
            witness_aid: witness.aid.clone(),
            receipt_announcements: notices,
        },
    };
    let capacity = MailboxCapacity::new(8)?;
    let query_service = WitnessKelQuery::new(read_handle);
    let witness_app = Box::pin(within(
        App::new()
            .mailbox_capacity(capacity)
            .actor(
                WitnessActor::new(capacity)
                    .stop_on_shutdown()
                    .with_interpreter(move || publishing.clone()),
            )
            .actor(
                WitnessQueryWorker::new(capacity)
                    .stop_on_shutdown()
                    .with_interpreter(move || query_service.clone()),
            )
            .actor_with(|ctx| {
                WitnessIngress::with_queries(
                    ctx.actor::<StopOnShutdown<WitnessActor>, _>(),
                    ctx.actor::<StopOnShutdown<WitnessQueryWorker>, _>(),
                    fixed_clock,
                )
            })
            .start(),
    ))
    .await??;
    let ingress = witness_app.actor::<WitnessIngress, _>();

    assert!(matches!(
        within(ingress.submit(fx.icp_frame)).await??,
        Ok(WitnessAck::Receipted { .. })
    ));
    assert_eq!(
        within(ingress.submit(fx.ixn2_frame)).await??,
        Ok(WitnessAck::Escrowed {
            cause: EscrowCause::OutOfOrder,
        })
    );
    assert_eq!(
        within(ingress.submit(fx.dip_frame)).await??,
        Ok(WitnessAck::Escrowed {
            cause: EscrowCause::UnanchoredDelegation,
        })
    );
    assert!(matches!(
        within(ingress.submit(fx.anchor_frame)).await??,
        Ok(WitnessAck::Receipted { .. })
    ));

    let mut rcpt = tables.receipts.clone();
    assert_receipt_present(&mut rcpt, fx.parent_aid.clone(), 2, fx.ixn2_said).await?;
    assert_receipt_present(&mut rcpt, fx.child_aid, 0, fx.dip_said).await?;

    let query1 = KelRangeQuery {
        subject: fx.parent_aid,
        from_sn: SequenceNo::new(0),
        limit: KelRangeLimit::new(2)?,
    };
    let page1 = within(ingress.query_kel_range(query1.clone())).await???;
    assert_eq!(page1.frames().frames().len(), 2);
    assert_eq!(
        page1.completeness(),
        RangeCompleteness::More {
            resume_from: SequenceNo::new(2),
        }
    );
    let query2 = page1.next_query(&query1)?.ok_or("expected second page")?;
    let page2 = within(ingress.query_kel_range(query2)).await???;
    assert_eq!(page2.frames().frames().len(), 1);
    assert_eq!(page2.completeness(), RangeCompleteness::Complete);
    // All 4 receipted events (icp, anchor ixn1, causally drained ixn2, causally drained dip)
    // emit WitnessReceipted notices strictly after durable receipt persistence (M3).
    assert_eq!(within(tables.notices.notices()).await??.len(), 4);

    within(witness_app.shutdown()).await??;
    tables.shutdown().await
}

fn out_of_order_frames(
    witness: &kel_fixtures::WitnessKey,
    seed: u8,
) -> Result<(CesrFrame, CesrFrame), Box<dyn Error>> {
    let (k0, k1) = (
        controller_key(seed)?,
        controller_key(seed.wrapping_add(50))?,
    );
    let icp = inception(&k0, &k1, WitnessSet::of(&[witness], 1))?;
    let aid = subject_of(&icp);
    let ixn1 = interaction(&icp, &aid, 1, vec![digest_seal(&[seed])?])?;
    let ixn2 = interaction(&ixn1, &aid, 2, vec![digest_seal(&[seed, 2])?])?;
    Ok((
        signed_frame(&icp, &k0, &[])?,
        signed_frame(&ixn2, &k0, &[])?,
    ))
}

async fn submit_at<W>(
    witness: &mut W,
    ticket: u64,
    frame: CesrFrame,
    received_at: StoreInstant,
) -> Outcome<WitnessKelEvent, selo_actors::WitnessingUncertainty>
where
    W: Service<WitnessKelEvent, selo_actors::WitnessingUncertainty>,
{
    run_service(
        witness,
        WitnessKelEvent {
            ticket: WitnessTicket::new(ticket),
            frame,
            received_at,
        },
    )
    .await
}

#[tokio::test]
async fn escrow_global_cap_blocks_throwaway_flood_and_ttl_sweep_reclaims_space() -> TestOutcome {
    let witness = witness_key(30)?;
    let tables = WitnessTables::start(EscrowLimits {
        per_controller: NonZeroU32::new(4).ok_or("nz")?,
        total: NonZeroU32::new(3).ok_or("nz")?,
        time_to_live: Duration::from_secs(60),
    })
    .await?;
    let mut receipting = WitnessReceipting {
        gate: KelCommitGate::new(
            tables.logs.clone(),
            WitnessCommitTerms {
                witness: witness.aid.clone(),
                admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
                event_limit: KelEventLimit::new(NonZeroU32::MAX),
            },
        ),
        signer: SoftwareWitnessSigner::new(witness_pair(30)?)?,
        receipts: tables.receipts.clone(),
        escrow: tables.escrow.clone(),
    };
    let mut drainer = EscrowDrainer {
        escrow: tables.escrow.clone(),
        witness: receipting.clone(),
        witness_aid: witness.aid.clone(),
        receipt_announcements: NoticeRecorder {
            log: tables.notices.clone(),
        },
    };

    for seed in 40_u8..43 {
        let (icp_frame, ixn2_frame) = out_of_order_frames(&witness, seed)?;
        let t = u64::from(seed) * 2;
        assert!(matches!(
            submit_at(&mut receipting, t, icp_frame, T0).await,
            Outcome::Completed(WitnessedKelEvent {
                ack: WitnessAck::Receipted { .. },
                ..
            })
        ));
        assert!(matches!(
            submit_at(&mut receipting, t + 1, ixn2_frame, T0).await,
            Outcome::Completed(WitnessedKelEvent {
                ack: WitnessAck::Escrowed {
                    cause: EscrowCause::OutOfOrder,
                },
                ..
            })
        ));
    }

    let (icp4_frame, ixn4_frame) = out_of_order_frames(&witness, 44)?;
    assert!(matches!(
        submit_at(&mut receipting, 100, icp4_frame, T0).await,
        Outcome::Completed(WitnessedKelEvent {
            ack: WitnessAck::Receipted { .. },
            ..
        })
    ));
    assert!(matches!(
        submit_at(&mut receipting, 101, ixn4_frame.clone(), T0).await,
        Outcome::Rejected {
            reason: WitnessingRefusal::Escrow(EscrowParkRefusal::EscrowFull { .. }),
            ..
        }
    ));

    let after_ttl = StoreInstant::from_unix_millis(T0.unix_millis() + 61_000);
    assert!(matches!(
        run_service(&mut drainer, SweepExpiredEscrow { now: after_ttl }).await,
        Outcome::Completed(3)
    ));
    assert!(matches!(
        submit_at(&mut receipting, 102, ixn4_frame, after_ttl).await,
        Outcome::Completed(WitnessedKelEvent {
            ack: WitnessAck::Escrowed {
                cause: EscrowCause::OutOfOrder,
            },
            ..
        })
    ));

    tables.shutdown().await
}

#[test]
fn gap_free_topic_catch_up_stashes_live_events_and_deduplicates_watermark() {
    let mut catch_up = GapFreeTopicCatchUp::<u64>::new(16);
    assert_eq!(
        catch_up.on_live_delivery(SequencedTopicEvent {
            sequence: 0,
            payload: 100,
        }),
        Some(100)
    );
    assert_eq!(
        catch_up.on_live_delivery(SequencedTopicEvent {
            sequence: 1,
            payload: 101,
        }),
        Some(101)
    );
    assert_eq!(
        catch_up.observe_admission(TopicReplayCompleteness::Page {
            resume_after_sequence: 1,
        }),
        Some(1)
    );
    assert_eq!(
        catch_up.phase(),
        TopicCatchUpPhase::CatchingUpGap {
            watermark: Some(1),
            resume_after_sequence: 1,
        }
    );

    assert_eq!(
        catch_up.on_live_delivery(SequencedTopicEvent {
            sequence: 4,
            payload: 104,
        }),
        None
    );
    assert_eq!(
        catch_up.on_live_delivery(SequencedTopicEvent {
            sequence: 5,
            payload: 105,
        }),
        None
    );
    assert_eq!(catch_up.stashed_len(), 2);

    let mut applied = vec![100, 101];
    for (seq, val) in [(2, 102), (3, 103), (4, 104)] {
        if let Some(item) = catch_up.on_catch_up_item(SequencedTopicEvent {
            sequence: seq,
            payload: val,
        }) {
            applied.push(item);
        }
    }

    applied.extend(catch_up.on_reached_live_tail());
    assert_eq!(applied, vec![100, 101, 102, 103, 104, 105]);
    assert_eq!(
        catch_up.phase(),
        TopicCatchUpPhase::Live { watermark: Some(5) }
    );
    assert_eq!(catch_up.stashed_len(), 0);
}

fn submit_event(ticket: u64, frame: CesrFrame) -> WitnessKelEvent {
    WitnessKelEvent {
        ticket: WitnessTicket::new(ticket),
        frame,
        received_at: T0,
    }
}

#[tokio::test]
async fn h1_junk_signed_out_of_order_refused_and_cannot_poison_escrow_slot() -> TestOutcome {
    let witness = witness_key(71)?;
    let (k0, k1, attacker) = (
        controller_key(72)?,
        controller_key(73)?,
        controller_key(74)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let ixn1 = interaction(&icp, &subject, 1, vec![digest_seal(b"sn1")?])?;
    let ixn2 = interaction(&ixn1, &subject, 2, vec![digest_seal(b"sn2")?])?;

    let tables = WitnessTables::start(default_limits()?).await?;
    let mut receipting = WitnessReceipting {
        gate: KelCommitGate::new(
            tables.logs.clone(),
            WitnessCommitTerms {
                witness: witness.aid.clone(),
                admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
                event_limit: KelEventLimit::new(NonZeroU32::new(16).ok_or("nz")?),
            },
        ),
        signer: SoftwareWitnessSigner::new(witness_pair(71)?)?,
        receipts: tables.receipts.clone(),
        escrow: tables.escrow.clone(),
    };
    let notices = NoticeRecorder {
        log: tables.notices.clone(),
    };
    let mut publishing = PublishingWitnessReceipting {
        inner: receipting.clone(),
        witness: witness.aid.clone(),
        receipt_announcements: notices.clone(),
        escrow_wake: EscrowDrainer {
            escrow: tables.escrow.clone(),
            witness: receipting.clone(),
            witness_aid: witness.aid.clone(),
            receipt_announcements: notices,
        },
    };

    assert!(matches!(
        run_service(
            &mut receipting,
            submit_event(1, signed_frame(&icp, &k0, &[])?)
        )
        .await,
        Outcome::Completed(WitnessedKelEvent {
            ack: WitnessAck::Receipted { .. },
            ..
        })
    ));

    // H1 defect inversion: junk-signed copy of (subject, sn=2, SAID) is refused before escrow.
    let junk = run_service(
        &mut receipting,
        submit_event(2, signed_frame(&ixn2, &attacker, &[])?),
    )
    .await;
    assert!(matches!(
        junk,
        Outcome::Rejected { ref reason, .. } if reason.to_wire() == WitnessRefusal::InvalidEvent
    ));

    // Genuine sn=2 parks in the unpoisoned slot, then commits and announces on sn=1 arrival!
    assert!(matches!(
        run_service(
            &mut receipting,
            submit_event(3, signed_frame(&ixn2, &k0, &[])?)
        )
        .await,
        Outcome::Completed(WitnessedKelEvent {
            ack: WitnessAck::Escrowed {
                cause: EscrowCause::OutOfOrder
            },
            ..
        })
    ));
    assert!(matches!(
        run_service(
            &mut publishing,
            submit_event(4, signed_frame(&ixn1, &k0, &[])?)
        )
        .await,
        Outcome::Completed(WitnessedKelEvent {
            ack: WitnessAck::Receipted { .. },
            ..
        })
    ));

    let expected_notices = vec![
        WitnessReceipted::new(
            subject.clone(),
            SequenceNo::new(1),
            EventSaid::new(ixn1.said().clone()),
            witness.aid.clone(),
        ),
        WitnessReceipted::new(
            subject,
            SequenceNo::new(2),
            EventSaid::new(ixn2.said().clone()),
            witness.aid,
        ),
    ];
    assert_eq!(within(tables.notices.notices()).await??, expected_notices);

    tables.shutdown().await
}

#[tokio::test]
async fn h2_throwaway_delegations_rejected_or_capped_leaving_controller_quota_intact() -> TestOutcome
{
    let witness = witness_key(81)?;
    let other_witness = witness_key(82)?;
    let (k0, k1) = (controller_key(83)?, controller_key(84)?);
    let icp = inception(&k0, &k1, WitnessSet::of(&[&witness], 1))?;
    let victim = subject_of(&icp);
    let ixn1 = interaction(&icp, &victim, 1, vec![digest_seal(b"v1")?])?;
    let ixn2 = interaction(&ixn1, &victim, 2, vec![digest_seal(b"v2")?])?;

    let limits = EscrowLimits {
        per_controller: NonZeroU32::new(4).ok_or("nz")?,
        total: NonZeroU32::new(16).ok_or("nz")?,
        time_to_live: Duration::from_secs(60),
    };
    let tables = WitnessTables::start(limits).await?;
    let mut receipting = WitnessReceipting {
        gate: KelCommitGate::new(
            tables.logs.clone(),
            WitnessCommitTerms {
                witness: witness.aid.clone(),
                admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
                event_limit: KelEventLimit::new(NonZeroU32::new(16).ok_or("nz")?),
            },
        ),
        signer: SoftwareWitnessSigner::new(witness_pair(81)?)?,
        receipts: tables.receipts.clone(),
        escrow: tables.escrow.clone(),
    };

    assert!(matches!(
        run_service(
            &mut receipting,
            submit_event(1, signed_frame(&icp, &k0, &[])?)
        )
        .await,
        Outcome::Completed(WitnessedKelEvent {
            ack: WitnessAck::Receipted { .. },
            ..
        })
    ));

    // H2a: non-designated throwaway dip is rejected before touching escrow.
    let (un_k0, un_k1) = (controller_key(90)?, controller_key(91)?);
    let non_designated_dip = delegated_inception(
        &victim,
        &un_k0,
        &un_k1,
        WitnessSet::of(&[&other_witness], 1),
    )?;
    let nd = run_service(
        &mut receipting,
        submit_event(2, signed_frame(&non_designated_dip, &un_k0, &[])?),
    )
    .await;
    assert!(matches!(
        nd,
        Outcome::Rejected { ref reason, .. } if reason.to_wire() == WitnessRefusal::UnknownSubject
    ));

    // H2b: validly self-signed throwaway dips cap at per_controller / 2 = 2, leaving victim's
    // own out-of-order sn=2 event free to park cleanly!
    for idx in 0_u8..3 {
        let (dk0, dk1) = (
            controller_key(100 + idx * 2)?,
            controller_key(101 + idx * 2)?,
        );
        let dip = delegated_inception(&victim, &dk0, &dk1, WitnessSet::of(&[&witness], 1))?;
        let outcome = run_service(
            &mut receipting,
            submit_event(10 + u64::from(idx), signed_frame(&dip, &dk0, &[])?),
        )
        .await;
        if idx < 2 {
            assert!(matches!(
                outcome,
                Outcome::Completed(WitnessedKelEvent {
                    ack: WitnessAck::Escrowed {
                        cause: EscrowCause::UnanchoredDelegation
                    },
                    ..
                })
            ));
        } else {
            assert!(matches!(
                outcome,
                Outcome::Rejected { ref reason, .. } if reason.to_wire() == WitnessRefusal::QuotaExceeded
            ));
        }
    }

    assert!(matches!(
        run_service(
            &mut receipting,
            submit_event(20, signed_frame(&ixn2, &k0, &[])?)
        )
        .await,
        Outcome::Completed(WitnessedKelEvent {
            ack: WitnessAck::Escrowed {
                cause: EscrowCause::OutOfOrder
            },
            ..
        })
    ));

    tables.shutdown().await
}

type InMemoryWitnessReceipting = WitnessReceipting<
    KelCommitGate<Entities<KelEntity, InMemoryStore, KelCborCodec>>,
    SoftwareWitnessSigner,
    InMemoryReceiptStore,
    InMemoryEscrowStore,
>;

fn witness_receipting_for(
    tables: &WitnessTables,
    seed: u8,
    admission: WitnessAdmissionPolicy,
) -> Result<InMemoryWitnessReceipting, Box<dyn Error>> {
    let witness = witness_key(seed)?;
    Ok(WitnessReceipting {
        gate: KelCommitGate::new(
            tables.logs.clone(),
            WitnessCommitTerms {
                witness: witness.aid,
                admission,
                event_limit: KelEventLimit::new(NonZeroU32::new(16).ok_or("nz")?),
            },
        ),
        signer: SoftwareWitnessSigner::new(witness_pair(seed)?)?,
        receipts: tables.receipts.clone(),
        escrow: tables.escrow.clone(),
    })
}

#[tokio::test]
async fn h3_quorum_key_states_verifies_bare_witnessed_kels_and_refuses_conflicts() -> TestOutcome {
    let (w1, w2) = (witness_key(121)?, witness_key(122)?);
    let (k0, k1, k2) = (
        controller_key(123)?,
        controller_key(124)?,
        controller_key(125)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::of(&[&w1], 1))?;
    let subject = subject_of(&icp);
    // Normal flow: bare frames with ZERO pre-attached receipts! Each witness commits and
    // persists its own signed receipt into its ReceiptStore.
    let icp_bare = signed_frame(&icp, &k0, &[])?;
    let rot_to_w2 = keri_codec::RotationBuilder::new()
        .prefix(subject.as_identifier().clone())
        .prior_event_said(icp.said().clone())
        .keys(vec![k1.verifying.clone()])
        .prior_witnesses(vec![w1.prefix()])
        .sn(1)
        .threshold(keri_events::SigningThreshold::Simple(1))
        .next_keys(vec![k2.commitment.clone()])
        .next_threshold(keri_events::SigningThreshold::Simple(1))
        .witness_removals(vec![w1.prefix()])
        .witness_additions(vec![w2.prefix()])
        .witness_threshold(1)
        .build()?;
    let rot_bare = signed_frame(&rot_to_w2, &k1, &[])?;

    let lag_tables = WitnessTables::start(default_limits()?).await?;
    let fresh_tables = WitnessTables::start(default_limits()?).await?;
    let mut w1_receipting = witness_receipting_for(
        &lag_tables,
        121,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    )?;
    let mut w2_receipting = witness_receipting_for(
        &fresh_tables,
        122,
        WitnessAdmissionPolicy::AcceptAnyValidEvent,
    )?;

    // w1 receipts bare icp (sn = 0); w2 receives w1's receipted icp (or pools w1's receipt!)
    // and receipts bare rot_to_w2 (sn = 1).
    assert!(matches!(
        submit_ack(&mut w1_receipting, 1, icp_bare.clone()).await?,
        WitnessAck::Receipted { .. }
    ));
    let icp_for_w2 = signed_frame(&icp, &k0, &[w1.receipt(&icp, 0)?])?;
    assert!(matches!(
        submit_ack(&mut w2_receipting, 2, icp_for_w2).await?,
        WitnessAck::Receipted { .. }
    ));
    assert!(matches!(
        submit_ack(&mut w2_receipting, 3, rot_bare).await?,
        WitnessAck::Receipted { .. }
    ));

    let two = NonZeroUsize::new(2).ok_or("nz")?;
    let req = ResolveControllerKeyState {
        controller: subject.clone(),
    };
    let member_w1 = WitnessQuorumMember {
        log: KelReadHandle::new(lag_tables.logs.clone(), w1.aid.clone()),
        receipts: lag_tables.receipts.clone(),
    };
    let member_w2 = WitnessQuorumMember {
        log: KelReadHandle::new(fresh_tables.logs.clone(), w2.aid.clone()),
        receipts: fresh_tables.receipts.clone(),
    };
    let mut single_witness_quorum = WitnessQuorumKeyStates::new(vec![member_w1.clone()], two);
    assert!(matches!(
        run_service(&mut single_witness_quorum, req.clone()).await,
        Outcome::Uncertain { .. }
    ));

    let mut quorum = WitnessQuorumKeyStates::new(vec![member_w1, member_w2], two);
    let Outcome::Completed(resolved) = run_service(&mut quorum, req.clone()).await else {
        return Err("expected freshest quorum key state".into());
    };
    let snapshot = resolved.snapshot;
    assert_eq!(snapshot.view().sn().value(), 1);
    assert_eq!(snapshot.view().keys(), &[k1.verifying]);

    // Conflicting bare ixn receipted by w1 at sn = 1 must fail closed (Rejected).
    let conflicting_ixn = interaction(&icp, &subject, 1, vec![digest_seal(b"fork-at-1")?])?;
    assert!(matches!(
        submit_ack(
            &mut w1_receipting,
            4,
            signed_frame(&conflicting_ixn, &k0, &[])?
        )
        .await?,
        WitnessAck::Receipted { .. }
    ));
    assert!(matches!(
        run_service(&mut quorum, req).await,
        Outcome::Rejected { .. }
    ));

    lag_tables.shutdown().await?;
    fresh_tables.shutdown().await
}

fn build_rct_frame(
    subject: &ControllerAid,
    icp: &keri_codec::SerializedEvent,
    wigs: &[cesr::core::primitives::Siger<'static>],
) -> Result<CesrFrame, Box<dyn Error>> {
    let rct_body = keri_codec::Serialize::serialize(&keri_events::Receipt::new(
        subject.as_identifier().clone(),
        cesr::core::primitives::Number::new(0),
        icp.said().clone(),
    ))?;
    let sigs = cesr_stream::group::WitnessIdxSigs::from_indexed_signatures(wigs)?;
    Ok(CesrFrame::new(bytes::Bytes::from(rct_body.frame_v1(
        None,
        Some(&sigs),
        None,
    )?))?)
}

async fn seed_byzantine_member(
    tables: &WitnessTables,
    witness: &kel_fixtures::WitnessKey,
    subject: &ControllerAid,
    icp: &keri_codec::SerializedEvent,
    icp_bare: CesrFrame,
    receipt: CesrFrame,
) -> TestOutcome {
    let mut gate = KelCommitGate::new(
        tables.logs.clone(),
        WitnessCommitTerms {
            witness: witness.aid.clone(),
            admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
            event_limit: KelEventLimit::new(NonZeroU32::new(16).ok_or("nz")?),
        },
    );
    assert!(matches!(
        run_service(
            &mut gate,
            selo_actors::CommitKelEvent {
                subject: subject.clone(),
                frame: icp_bare,
            },
        )
        .await,
        Outcome::Completed(_)
    ));
    let mut receipts = tables.receipts.clone();
    assert!(matches!(
        run_service(
            &mut receipts,
            PlaceReceipt {
                coordinate: ReceiptCoordinate {
                    subject: subject.clone(),
                    sn: SequenceNo::new(0),
                    event_said: EventSaid::new(icp.said().clone()),
                },
                branch_generation: 0,
                observed_log_generation: 0,
                receipt,
            },
        )
        .await,
        Outcome::Completed(selo_actors::ReceiptPlacement::Stored)
    ));
    Ok(())
}

#[tokio::test]
async fn m2_quorum_pools_bare_toad_two_receipts_and_ignores_byzantine_receipts() -> TestOutcome {
    let (w1, w2, w3, w4) = (
        witness_key(181)?,
        witness_key(182)?,
        witness_key(183)?,
        witness_key(187)?,
    );
    let (k0, k1) = (controller_key(184)?, controller_key(185)?);
    // toad = 2 across [w1, w2, w3, w4]: ZERO pre-attached receipts on the bare inception frame!
    let icp = inception(&k0, &k1, WitnessSet::of(&[&w1, &w2, &w3, &w4], 2))?;
    let subject = subject_of(&icp);
    let icp_bare = signed_frame(&icp, &k0, &[])?;

    let (t1, t2, t3, t4) = (
        WitnessTables::start(default_limits()?).await?,
        WitnessTables::start(default_limits()?).await?,
        WitnessTables::start(default_limits()?).await?,
        WitnessTables::start(default_limits()?).await?,
    );
    let mut r1 = witness_receipting_for(&t1, 181, WitnessAdmissionPolicy::DesignatedWitnessOnly)?;
    let mut r2 = witness_receipting_for(&t2, 182, WitnessAdmissionPolicy::DesignatedWitnessOnly)?;

    // Honest w1 and w2 each commit and store ONLY their own receipt (1 < toad = 2 alone).
    assert!(matches!(
        submit_ack(&mut r1, 1, icp_bare.clone()).await?,
        WitnessAck::Receipted { .. }
    ));
    assert!(matches!(
        submit_ack(&mut r2, 2, icp_bare.clone()).await?,
        WitnessAck::Receipted { .. }
    ));

    // Byzantine w3 stores a forged signature; Byzantine w4 stores a 128-copy valid receipt
    // designed to trip the verifier's 128-receipt-signature-per-event limit!
    let forged_rct = build_rct_frame(&subject, &icp, &[witness_key(186)?.receipt(&icp, 2)?])?;
    let repeated_wigs = vec![w4.receipt(&icp, 3)?; 128];
    let bloated_rct = build_rct_frame(&subject, &icp, &repeated_wigs)?;
    seed_byzantine_member(&t3, &w3, &subject, &icp, icp_bare.clone(), forged_rct).await?;
    seed_byzantine_member(&t4, &w4, &subject, &icp, icp_bare, bloated_rct).await?;

    let two = NonZeroUsize::new(2).ok_or("nz")?;
    let mut quorum = WitnessQuorumKeyStates::new(
        vec![
            WitnessQuorumMember {
                log: KelReadHandle::new(t1.logs.clone(), w1.aid),
                receipts: t1.receipts.clone(),
            },
            WitnessQuorumMember {
                log: KelReadHandle::new(t2.logs.clone(), w2.aid),
                receipts: t2.receipts.clone(),
            },
            WitnessQuorumMember {
                log: KelReadHandle::new(t3.logs.clone(), w3.aid),
                receipts: t3.receipts.clone(),
            },
            WitnessQuorumMember {
                log: KelReadHandle::new(t4.logs.clone(), w4.aid),
                receipts: t4.receipts.clone(),
            },
        ],
        two,
    );
    // Both forged w3 and 128-copy bloated w4 receipts are dropped; honest w1 + w2 pool their
    // individual receipts to satisfy toad = 2 and return k0 cleanly!
    let Outcome::Completed(resolved) = run_service(
        &mut quorum,
        ResolveControllerKeyState {
            controller: subject,
        },
    )
    .await
    else {
        return Err("expected pooled toad=2 quorum despite Byzantine w3 and w4".into());
    };
    let snapshot = resolved.snapshot;
    assert_eq!(snapshot.view().sn().value(), 0);
    assert_eq!(snapshot.view().keys(), &[k0.verifying]);

    t1.shutdown().await?;
    t2.shutdown().await?;
    t3.shutdown().await?;
    t4.shutdown().await
}

#[tokio::test]
async fn m1_attacker_mixed_keys_and_stripped_ondex_refused_before_escrow() -> TestOutcome {
    let witness = witness_key(171)?;
    let (k0, k1, k2, attacker) = (
        controller_key(172)?,
        controller_key(173)?,
        controller_key(174)?,
        controller_key(175)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let ixn1 = interaction(&icp, &subject, 1, vec![digest_seal(b"gap-sn1")?])?;

    // Attack A: out-of-order rotation listing [victim_next_key, attacker_key] with threshold 1,
    // signed only by attacker_key at index 1.
    let mixed_ooo_rot = keri_codec::RotationBuilder::new()
        .prefix(subject.as_identifier().clone())
        .prior_event_said(ixn1.said().clone())
        .keys(vec![k1.verifying.clone(), attacker.verifying.clone()])
        .prior_witnesses(vec![witness.prefix()])
        .sn(2)
        .threshold(keri_events::SigningThreshold::Simple(1))
        .next_keys(vec![attacker.commitment.clone()])
        .next_threshold(keri_events::SigningThreshold::Simple(1))
        .witness_threshold(1)
        .build()?;
    let mixed_ooo_frame = signed_frame_at(&mixed_ooo_rot, &attacker, 1, IndexMode::Both, &[])?;

    // Attack B: genuine out-of-order rotation re-encoded with CurrentOnly (stripped ondex).
    let genuine_ooo_rot = rotation(RotationSpec {
        subject: &subject,
        prior: ixn1.said(),
        sn: 2,
        revealed: &k1,
        next: &k2,
        prior_witnesses: vec![witness.prefix()],
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    let stripped_ondex_frame =
        signed_frame_at(&genuine_ooo_rot, &k1, 0, IndexMode::CurrentOnly, &[])?;

    // Attack C: next-in-line 2-of-2 rotation listing [victim_next_key, attacker_key] signed
    // only by attacker_key (Awaiting(Signatures) without any verified opening signature).
    let mixed_partial_rot = keri_codec::RotationBuilder::new()
        .prefix(subject.as_identifier().clone())
        .prior_event_said(icp.said().clone())
        .keys(vec![k1.verifying.clone(), attacker.verifying.clone()])
        .prior_witnesses(vec![witness.prefix()])
        .sn(1)
        .threshold(keri_events::SigningThreshold::Simple(2))
        .next_keys(vec![attacker.commitment.clone()])
        .next_threshold(keri_events::SigningThreshold::Simple(1))
        .witness_threshold(1)
        .build()?;
    let mixed_partial_frame =
        signed_frame_at(&mixed_partial_rot, &attacker, 1, IndexMode::Both, &[])?;

    let tables = WitnessTables::start(default_limits()?).await?;
    let mut receipting = WitnessReceipting {
        gate: KelCommitGate::new(
            tables.logs.clone(),
            WitnessCommitTerms {
                witness: witness.aid.clone(),
                admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
                event_limit: KelEventLimit::new(NonZeroU32::new(16).ok_or("nz")?),
            },
        ),
        signer: SoftwareWitnessSigner::new(witness_pair(171)?)?,
        receipts: tables.receipts.clone(),
        escrow: tables.escrow.clone(),
    };

    assert!(matches!(
        submit_ack(&mut receipting, 1, signed_frame(&icp, &k0, &[])?).await?,
        WitnessAck::Receipted { .. }
    ));

    for (ticket, forged) in [
        (2, mixed_ooo_frame),
        (3, stripped_ondex_frame),
        (4, mixed_partial_frame),
    ] {
        let out = run_service(&mut receipting, submit_event(ticket, forged)).await;
        assert!(matches!(
            out,
            Outcome::Rejected { ref reason, .. } if reason.to_wire() == WitnessRefusal::InvalidEvent
        ));
    }

    tables.shutdown().await
}

#[tokio::test]
async fn h1_fake_next_rotation_and_out_of_order_rotation_refused_before_escrow() -> TestOutcome {
    let witness = witness_key(141)?;
    let (k0, k1, attacker_k1, attacker_k2) = (
        controller_key(142)?,
        controller_key(143)?,
        controller_key(144)?,
        controller_key(145)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);

    // Fake next-in-line rotation (sn = 1) using an attacker key that does NOT open prior.next_keys().
    let fake_next_rot = rotation(RotationSpec {
        subject: &subject,
        prior: icp.said(),
        sn: 1,
        revealed: &attacker_k1,
        next: &attacker_k2,
        prior_witnesses: vec![witness.prefix()],
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    // Self-signed out-of-order rotation (sn = 2 > head + 1) using arbitrary attacker keys.
    let ooo_rot = rotation(RotationSpec {
        subject: &subject,
        prior: fake_next_rot.said(),
        sn: 2,
        revealed: &attacker_k2,
        next: &attacker_k1,
        prior_witnesses: vec![witness.prefix()],
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;

    let tables = WitnessTables::start(default_limits()?).await?;
    let mut receipting = WitnessReceipting {
        gate: KelCommitGate::new(
            tables.logs.clone(),
            WitnessCommitTerms {
                witness: witness.aid.clone(),
                admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
                event_limit: KelEventLimit::new(NonZeroU32::new(16).ok_or("nz")?),
            },
        ),
        signer: SoftwareWitnessSigner::new(witness_pair(141)?)?,
        receipts: tables.receipts.clone(),
        escrow: tables.escrow.clone(),
    };

    assert!(matches!(
        run_service(
            &mut receipting,
            submit_event(1, signed_frame(&icp, &k0, &[])?)
        )
        .await,
        Outcome::Completed(WitnessedKelEvent {
            ack: WitnessAck::Receipted { .. },
            ..
        })
    ));

    let fake_next = run_service(
        &mut receipting,
        submit_event(2, signed_frame(&fake_next_rot, &attacker_k1, &[])?),
    )
    .await;
    assert!(matches!(
        fake_next,
        Outcome::Rejected { ref reason, .. } if reason.to_wire() == WitnessRefusal::InvalidEvent
    ));

    let ooo = run_service(
        &mut receipting,
        submit_event(3, signed_frame(&ooo_rot, &attacker_k2, &[])?),
    )
    .await;
    assert!(matches!(
        ooo,
        Outcome::Rejected { ref reason, .. } if reason.to_wire() == WitnessRefusal::InvalidEvent
    ));

    tables.shutdown().await
}

async fn submit_ack<W>(
    witness: &mut W,
    ticket: u64,
    frame: CesrFrame,
) -> Result<WitnessAck, Box<dyn Error>>
where
    W: Service<WitnessKelEvent, selo_actors::WitnessingUncertainty>,
{
    match run_service(witness, submit_event(ticket, frame)).await {
        Outcome::Completed(done) => Ok(done.ack),
        Outcome::Rejected { reason, .. } => Err(format!("witness rejected: {reason:?}").into()),
        Outcome::Uncertain { reason, .. } => Err(format!("witness uncertain: {reason:?}").into()),
    }
}

#[tokio::test]
async fn m3_same_controller_dip_and_ixn2_both_drain_in_single_cascade() -> TestOutcome {
    let witness = witness_key(151)?;
    let (k0, k1) = (controller_key(152)?, controller_key(153)?);
    let (child_k0, child_k1) = (controller_key(154)?, controller_key(155)?);
    let icp = inception(&k0, &k1, WitnessSet::of(&[&witness], 1))?;
    let parent_aid = subject_of(&icp);
    let dip = delegated_inception(
        &parent_aid,
        &child_k0,
        &child_k1,
        WitnessSet::of(&[&witness], 1),
    )?;
    let child_aid = subject_of(&dip);
    let ixn1 = interaction(&icp, &parent_aid, 1, vec![digest_seal(b"plain-sn1")?])?;
    let ixn2_anchor = interaction(&ixn1, &parent_aid, 2, vec![event_seal(&dip, &child_aid, 0)])?;

    let tables = WitnessTables::start(default_limits()?).await?;
    let base_receipting = WitnessReceipting {
        gate: KelCommitGate::new(
            tables.logs.clone(),
            WitnessCommitTerms {
                witness: witness.aid.clone(),
                admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
                event_limit: KelEventLimit::new(NonZeroU32::MAX),
            },
        ),
        signer: SoftwareWitnessSigner::new(witness_pair(151)?)?,
        receipts: tables.receipts.clone(),
        escrow: tables.escrow.clone(),
    };
    let notices = NoticeRecorder {
        log: tables.notices.clone(),
    };
    let mut publishing = PublishingWitnessReceipting {
        inner: base_receipting.clone(),
        witness: witness.aid.clone(),
        receipt_announcements: notices.clone(),
        escrow_wake: EscrowDrainer {
            escrow: tables.escrow.clone(),
            witness: base_receipting,
            witness_aid: witness.aid.clone(),
            receipt_announcements: notices,
        },
    };

    assert!(matches!(
        submit_ack(&mut publishing, 1, signed_frame(&icp, &k0, &[])?).await?,
        WitnessAck::Receipted { .. }
    ));
    // Park both dip (sn=0) and ixn2_anchor (sn=2) under parent_aid; dip sorts before ixn2!
    assert_eq!(
        submit_ack(&mut publishing, 2, signed_frame(&dip, &child_k0, &[])?).await?,
        WitnessAck::Escrowed {
            cause: EscrowCause::UnanchoredDelegation,
        }
    );
    assert_eq!(
        submit_ack(&mut publishing, 3, signed_frame(&ixn2_anchor, &k0, &[])?).await?,
        WitnessAck::Escrowed {
            cause: EscrowCause::OutOfOrder,
        }
    );
    // Submitting ixn1 drains ixn2_anchor on pass 1 and re-drains parent_aid on pass 2 for dip!
    assert!(matches!(
        submit_ack(&mut publishing, 4, signed_frame(&ixn1, &k0, &[])?).await?,
        WitnessAck::Receipted { .. }
    ));

    let mut rcpt = tables.receipts.clone();
    assert_receipt_present(
        &mut rcpt,
        parent_aid,
        2,
        EventSaid::new(ixn2_anchor.said().clone()),
    )
    .await?;
    assert_receipt_present(&mut rcpt, child_aid, 0, EventSaid::new(dip.said().clone())).await?;
    assert_eq!(within(tables.notices.notices()).await??.len(), 4);

    tables.shutdown().await
}

#[tokio::test]
async fn h4_live_event_stalled_during_higher_sn_recovery_retries_and_succeeds() -> TestOutcome {
    let witness = witness_key(161)?;
    let (k0, k1, k2) = (
        controller_key(162)?,
        controller_key(163)?,
        controller_key(164)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let ixn1 = interaction(&icp, &subject, 1, vec![digest_seal(b"live-sn1")?])?;
    let ixn2 = interaction(&ixn1, &subject, 2, vec![digest_seal(b"superseded-sn2")?])?;
    let rot2_prime = rotation(RotationSpec {
        subject: &subject,
        prior: ixn1.said(),
        sn: 2,
        revealed: &k1,
        next: &k2,
        prior_witnesses: vec![witness.prefix()],
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    let ixn1_said = EventSaid::new(ixn1.said().clone());

    let tables = WitnessTables::start(default_limits()?).await?;
    let stalled = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let receipting = WitnessReceipting {
        gate: KelCommitGate::new(
            tables.logs.clone(),
            WitnessCommitTerms {
                witness: witness.aid.clone(),
                admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
                event_limit: KelEventLimit::new(NonZeroU32::MAX),
            },
        ),
        signer: SoftwareWitnessSigner::new(witness_pair(161)?)?,
        receipts: StallingReceiptStore {
            inner: tables.receipts.clone(),
            stall_event: ixn1_said.clone(),
            stalled: Arc::clone(&stalled),
            release: Arc::clone(&release),
            hit_once: Arc::new(AtomicBool::new(false)),
        },
        escrow: tables.escrow.clone(),
    };
    let capacity = MailboxCapacity::new(8)?;
    let witness_app = Box::pin(within(
        App::new()
            .mailbox_capacity(capacity)
            .actor(
                WitnessActor::new(capacity)
                    .stop_on_shutdown()
                    .with_interpreter(move || receipting.clone()),
            )
            .actor_with(|ctx| {
                WitnessIngress::new(ctx.actor::<StopOnShutdown<WitnessActor>, _>(), fixed_clock)
            })
            .start(),
    ))
    .await??;
    let ingress = witness_app.actor::<WitnessIngress, _>();

    assert!(matches!(
        within(ingress.submit(signed_frame(&icp, &k0, &[])?)).await??,
        Ok(WitnessAck::Receipted { .. })
    ));

    // Start ixn1 (sn=1); commits at gen=0, signs, then stalls before PlaceReceipt.
    let ingress_ixn1 = ingress.clone();
    let ixn1_frame = signed_frame(&ixn1, &k0, &[])?;
    let task_ixn1 = tokio::spawn(async move { ingress_ixn1.submit(ixn1_frame).await });
    within(stalled.notified()).await?;

    // Commit ixn2 (sn=2) and then Rule A recovery rot2' (sn=2), bumping branch_generation to 1
    // while leaving ixn1 (sn=1) live!
    assert!(matches!(
        within(ingress.submit(signed_frame(&ixn2, &k0, &[])?)).await??,
        Ok(WitnessAck::Receipted { .. })
    ));
    assert!(matches!(
        within(ingress.submit(signed_frame(&rot2_prime, &k1, &[])?)).await??,
        Ok(WitnessAck::Receipted { .. })
    ));

    // Release ixn1: PlaceReceipt hits StaleBranchGeneration, re-checks KelCommitGate, sees ixn1
    // is still live at log_branch_generation = 1, retries PlaceReceipt, and succeeds!
    release.notify_one();
    assert!(matches!(
        within(task_ixn1).await???,
        Ok(WitnessAck::Receipted { .. })
    ));

    let mut reader = tables.receipts.clone();
    assert_receipt_present(&mut reader, subject, 1, ixn1_said).await?;

    within(witness_app.shutdown()).await??;
    tables.shutdown().await
}
