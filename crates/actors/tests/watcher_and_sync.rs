//! Verified-Signature Duplicity Discrimination, Watcher standing, and spoofed-notice guards:
//! - Case A (Rogue Witness): forged/corrupt frame -> `WitnessFault::InvalidFrameServed`;
//!   controller stays clean in `DuplicityEntity` and `EvictController` is called 0 times;
//! - Case B (Rule A Superseding Recovery): valid recovery rotation -> `SupersedingRecovery`;
//!   controller stays clean and `EvictController` is called 0 times;
//! - Case C (Equivocating Controller): two validly signed conflicting `ixn` events ->
//!   committed to `DuplicityEntity`, `EvictController` called, `WatcherIngress::query_standing`
//!   (`OperationMutability::ReadOnly`) returns `Duplicitous`, and reversed order is idempotent;
//! - Spoofed `WitnessReceipted` notice whose publisher != named witness is refused by
//!   `VerifiedWitnessReceipted::admit`.

mod kel_fixtures;

use std::error::Error;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use bombay::MailboxCapacity;
use bombay::actors::external::{Outcome, Service};
use bombay::durable::StoreConfig;
use bombay::ports::identity::{
    ActorName, PrincipalAid, RuntimeSessionId, ScopedActorId, TopicPublisherId,
};
use bombay::prelude::*;
use bombay::remote::{OperationMutability, RevocationFloorState};
use bytes::Bytes;
use kel_fixtures::{
    RotationSpec, WitnessSet, controller_key, digest_seal, inception, interaction, rotation,
    signed_frame, subject_of, witness_key,
};
use keri::KeyStateSnapshot;
use mnesis_inmemory::InMemoryStore;
use mnesis_store::Store;
use selo_actors::{
    CompareServedFrames, DuplicityEntity, EvictController, EvictionOutcome, FrameComparisonVerdict,
    KelCborCodec, StoreFault, WatcherBackend, WatcherIngress, WatcherWorker, WitnessFault,
    WitnessSyncCoordinator,
};
use selo_bombay::{
    DuplicityStanding, VerifiedWitnessReceipted, WATCHER_PROTOCOL, WitnessNoticeRefusal,
    WitnessReceipted, infra_mesh_node,
};
use selo_core::{CesrFrame, ControllerAid, EventSaid, InfraNodeAid, SequenceNo};
use selo_verify::{VerificationPolicy, Verifier};
use tokio::time::timeout;

type TestOutcome = Result<(), Box<dyn Error>>;
type StopWatcher = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = TestOutcome>>>>;

async fn within<Work: Future>(work: Work) -> Result<Work::Output, Box<dyn Error>> {
    Ok(timeout(Duration::from_secs(10), work).await?)
}

#[derive(Default)]
struct RecordedEvictions {
    evicted: Vec<ControllerAid>,
}

#[bombay::actor]
impl RecordedEvictions {
    fn record(&mut self, controller: ControllerAid) {
        self.evicted.push(controller);
    }

    fn all(&self) -> Vec<ControllerAid> {
        self.evicted.clone()
    }
}

#[derive(Clone)]
struct RecordingEvictor {
    log: ActorRef<RecordedEvictions>,
}

impl Service<EvictController, StoreFault> for RecordingEvictor {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        evictor: Self,
        operation: EvictController,
    ) -> Outcome<EvictController, StoreFault> {
        match evictor.log.record(operation.controller.clone()).await {
            Ok(()) => Outcome::Completed(RevocationFloorState::Exact),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

struct DuplicityFixtures {
    w1: InfraNodeAid,
    w2: InfraNodeAid,
    subject: ControllerAid,
    prior_state: KeyStateSnapshot,
    first_ixn_frame: CesrFrame,
    rival_ixn_frame: CesrFrame,
    rot_frame: CesrFrame,
    forged_frame: CesrFrame,
    corrupt_frame: CesrFrame,
}

fn build_duplicity_fixtures() -> Result<DuplicityFixtures, Box<dyn Error>> {
    let w1 = witness_key(10)?;
    let w2 = witness_key(11)?;
    let (k0, k1, k2) = (
        controller_key(20)?,
        controller_key(21)?,
        controller_key(22)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::of(&[&w1, &w2], 1))?;
    let subject = subject_of(&icp);
    let icp_frame = signed_frame(&icp, &k0, &[w1.receipt(&icp, 0)?])?;
    let prior_kel =
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(icp_frame.as_bytes())?;
    let ixn_a = interaction(&icp, &subject, 1, vec![digest_seal(&[1])?])?;
    let ixn_b = interaction(&icp, &subject, 1, vec![digest_seal(&[2])?])?;
    let rot_recovery = rotation(RotationSpec {
        subject: &subject,
        prior: icp.said(),
        sn: 1,
        revealed: &k1,
        next: &k2,
        prior_witnesses: vec![w1.prefix(), w2.prefix()],
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    Ok(DuplicityFixtures {
        w1: w1.aid,
        w2: w2.aid,
        subject,
        prior_state: prior_kel.snapshot().clone(),
        first_ixn_frame: signed_frame(&ixn_a, &k0, &[])?,
        rival_ixn_frame: signed_frame(&ixn_b, &k0, &[])?,
        rot_frame: signed_frame(&rot_recovery, &k1, &[])?,
        forged_frame: signed_frame(&ixn_b, &k1, &[])?,
        corrupt_frame: CesrFrame::new(Bytes::from_static(b"not a valid cesr frame"))?,
    })
}

struct RunningWatcher {
    ingress: ActorRef<WatcherIngress>,
    evictions: ActorRef<RecordedEvictions>,
    coordinator: WitnessSyncCoordinator<InMemoryStore, RecordingEvictor>,
    stop: StopWatcher,
}

impl RunningWatcher {
    async fn start() -> Result<Self, Box<dyn Error>> {
        let capacity = MailboxCapacity::new(8)?;
        let store_cfg =
            StoreConfig::new(Store::new(InMemoryStore::new())).codec(KelCborCodec::default());
        let app = within(
            App::new()
                .mailbox_capacity(capacity)
                .store(store_cfg)
                .actor(DuplicityEntity)
                .actor(RecordedEvictions::default())
                .actor_with(move |ctx| {
                    let backend =
                        WatcherBackend::new(ctx.entities_read_only::<DuplicityEntity, _>());
                    WatcherWorker::new(capacity)
                        .stop_on_shutdown()
                        .with_interpreter(move || backend.clone())
                })
                .actor_with(|ctx| {
                    WatcherIngress::new(ctx.actor::<StopOnShutdown<WatcherWorker>, _>())
                })
                .start(),
        )
        .await??;
        let ingress = app.actor::<WatcherIngress, _>();
        let evictions = app.actor::<RecordedEvictions, _>();
        let coordinator = WitnessSyncCoordinator {
            duplicity: app.entities::<DuplicityEntity, _>(),
            evictor: RecordingEvictor {
                log: evictions.clone(),
            },
        };
        Ok(Self {
            ingress,
            evictions,
            coordinator,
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

#[test]
fn watcher_ingress_protocol_and_read_only_mutability_match_spec() {
    assert_eq!(
        <WatcherIngress as bombay::remote::RemoteProtocol>::PROTOCOL,
        WATCHER_PROTOCOL
    );
    assert_eq!(
        <WatcherIngress as bombay::remote::RemoteProtocol>::operation_mutability("query_standing"),
        Some(OperationMutability::ReadOnly)
    );
}

#[test]
fn spoofed_witness_receipted_notice_is_refused_before_watcher_acts() -> TestOutcome {
    let witness_a = witness_key(1)?;
    let witness_b = witness_key(2)?;
    let (k0, k1) = (controller_key(3)?, controller_key(4)?);
    let icp = inception(&k0, &k1, WitnessSet::of(&[&witness_a, &witness_b], 1))?;
    let subject = subject_of(&icp);
    let said = EventSaid::new(icp.said().clone());

    let spoofed_notice = WitnessReceipted::new(subject, SequenceNo::new(0), said, witness_a.aid);
    let publisher_b_node = infra_mesh_node(&witness_b.aid)?;
    let principal = PrincipalAid::from(publisher_b_node.clone());
    let runtime = RuntimeSessionId::try_from(Box::<str>::from("watcher-test"))
        .map_err(|err| format!("runtime id: {err:?}"))?;
    let actor_name = ActorName::try_from(Box::<str>::from("witness"))
        .map_err(|err| format!("actor name: {err:?}"))?;
    let publisher_b = TopicPublisherId {
        node: publisher_b_node,
        principal: principal.clone(),
        runtime,
        actor: ScopedActorId {
            controller: principal,
            name: actor_name,
        },
    };
    assert_eq!(
        VerifiedWitnessReceipted::admit(&publisher_b, spoofed_notice),
        Err(WitnessNoticeRefusal::WitnessNotPublisher)
    );
    Ok(())
}

#[tokio::test]
async fn rogue_witness_frames_and_superseding_recovery_never_convict_or_evict_controller()
-> TestOutcome {
    let fx = build_duplicity_fixtures()?;
    let mut watcher = RunningWatcher::start().await?;

    // Forged signature and corrupt bytes served by rogue witness w2 -> WitnessFault, NO eviction.
    for bad_frame in [fx.forged_frame, fx.corrupt_frame] {
        let faulted = WitnessSyncCoordinator::run(
            watcher.coordinator.prepare(),
            CompareServedFrames {
                subject: fx.subject.clone(),
                prior_state: fx.prior_state.clone(),
                first_witness: fx.w1.clone(),
                first_frame: fx.first_ixn_frame.clone(),
                second_witness: fx.w2.clone(),
                second_frame: bad_frame,
            },
        )
        .await;
        assert!(matches!(
            faulted,
            Outcome::Completed(FrameComparisonVerdict::WitnessFaulted(
                WitnessFault::InvalidFrameServed { ref witness, .. }
            )) if witness == &fx.w2
        ));
    }

    // Legal Rule A superseding recovery rotation -> SupersedingRecovery, NO conviction.
    let recovery = WitnessSyncCoordinator::run(
        watcher.coordinator.prepare(),
        CompareServedFrames {
            subject: fx.subject.clone(),
            prior_state: fx.prior_state,
            first_witness: fx.w1,
            first_frame: fx.first_ixn_frame,
            second_witness: fx.w2.clone(),
            second_frame: fx.rot_frame,
        },
    )
    .await;
    assert!(matches!(
        recovery,
        Outcome::Completed(FrameComparisonVerdict::SupersedingRecovery {
            ref winner_witness,
            ..
        }) if winner_witness == &fx.w2
    ));
    assert_eq!(
        within(watcher.ingress.query_standing(fx.subject)).await??,
        Ok(DuplicityStanding::Unobserved)
    );
    assert_eq!(within(watcher.evictions.all()).await??, Vec::new());
    watcher.shutdown().await
}

#[tokio::test]
async fn equivocating_controller_is_convicted_idempotently_and_evicted() -> TestOutcome {
    let fx = build_duplicity_fixtures()?;
    let mut watcher = RunningWatcher::start().await?;

    let convicted = WitnessSyncCoordinator::run(
        watcher.coordinator.prepare(),
        CompareServedFrames {
            subject: fx.subject.clone(),
            prior_state: fx.prior_state.clone(),
            first_witness: fx.w1.clone(),
            first_frame: fx.first_ixn_frame.clone(),
            second_witness: fx.w2.clone(),
            second_frame: fx.rival_ixn_frame.clone(),
        },
    )
    .await;
    let first_evidence = match convicted {
        Outcome::Completed(FrameComparisonVerdict::ControllerDuplicitous {
            evidence,
            eviction,
        }) => {
            assert_eq!(
                eviction,
                EvictionOutcome::Confirmed {
                    floor_state: RevocationFloorState::Exact,
                }
            );
            evidence
        }
        Outcome::Completed(_) | Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
            return Err("expected ControllerDuplicitous verdict".into());
        }
    };

    // Reversed reporting order derives the exact same canonical DelEvidenceSaid idempotently.
    let reversed = WitnessSyncCoordinator::run(
        watcher.coordinator.prepare(),
        CompareServedFrames {
            subject: fx.subject.clone(),
            prior_state: fx.prior_state,
            first_witness: fx.w2,
            first_frame: fx.rival_ixn_frame,
            second_witness: fx.w1,
            second_frame: fx.first_ixn_frame,
        },
    )
    .await;
    match reversed {
        Outcome::Completed(FrameComparisonVerdict::ControllerDuplicitous { evidence, .. }) => {
            assert_eq!(evidence.evidence_said, first_evidence.evidence_said);
        }
        Outcome::Completed(_) | Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
            return Err("expected idempotent ControllerDuplicitous verdict".into());
        }
    }

    assert_eq!(
        within(watcher.ingress.query_standing(fx.subject.clone())).await??,
        Ok(DuplicityStanding::Duplicitous {
            evidence: first_evidence,
        })
    );
    assert_eq!(
        within(watcher.evictions.all()).await??.first(),
        Some(&fx.subject)
    );
    watcher.shutdown().await
}
