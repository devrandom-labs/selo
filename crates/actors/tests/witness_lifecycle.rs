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
use std::num::NonZeroU32;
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
use kel_fixtures::{
    RotationSpec, WitnessSet, controller_key, delegated_inception, digest_seal, event_seal,
    inception, interaction, rotation, signed_frame, subject_of, witness_key, witness_pair,
};
use mnesis_inmemory::InMemoryStore;
use mnesis_store::Store;
use selo_actors::{
    AnnounceWitnessReceipt, ClockFault, EscrowDrainer, EscrowLimits, EscrowParkRefusal,
    GapFreeTopicCatchUp, InMemoryEscrowStore, InMemoryEscrowTable, InMemoryReceiptStore,
    InMemoryReceiptTable, KelCborCodec, KelCommitGate, KelEntity, KelEventLimit, KelReadHandle,
    PlaceReceipt, PublishingWitnessReceipting, ReadReceipt, ReceiptCoordinate, ReceiptLookup,
    SequencedTopicEvent, SoftwareWitnessSigner, StoreFault, StoreInstant, SupersedeReceipt,
    SweepExpiredEscrow, TopicCatchUpPhase, WitnessActor, WitnessAdmissionPolicy,
    WitnessCommitTerms, WitnessIngress, WitnessKelEvent, WitnessKelQuery, WitnessQueryWorker,
    WitnessReceipting, WitnessTicket, WitnessedKelEvent, WitnessingRefusal,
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
        <WitnessIngress as bombay::remote::RemoteActor>::PROTOCOL,
        WITNESS_PROTOCOL
    );
    assert_eq!(
        <WitnessIngress as bombay::remote::RemoteActor>::operation_mutability("query_kel_range"),
        Some(OperationMutability::ReadOnly)
    );
    assert_eq!(
        <WitnessIngress as bombay::remote::RemoteActor>::operation_mutability("submit"),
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
    let publishing = PublishingWitnessReceipting {
        inner: base_receipting.clone(),
        witness: witness.aid.clone(),
        receipt_announcements: NoticeRecorder {
            log: tables.notices.clone(),
        },
        escrow_wake: EscrowDrainer {
            escrow: tables.escrow.clone(),
            witness: base_receipting,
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
    assert_eq!(within(tables.notices.notices()).await??.len(), 2);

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
            watermark: 1,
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

    let mut applied = vec![101];
    for (seq, val) in [(2, 102), (3, 103), (4, 104)] {
        if let Some(item) = catch_up.on_catch_up_item(SequencedTopicEvent {
            sequence: seq,
            payload: val,
        }) {
            applied.push(item);
        }
    }

    applied.extend(catch_up.on_reached_live_tail());
    assert_eq!(applied, vec![101, 102, 103, 104, 105]);
    assert_eq!(catch_up.phase(), TopicCatchUpPhase::Live { watermark: 5 });
    assert_eq!(catch_up.stashed_len(), 0);
}
