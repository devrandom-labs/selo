//! The witness as other nodes reach it: an ingress that stamps each submitted key event with
//! its clock, and an actor that runs one witnessing operation per event and answers each
//! submitter with what became of its own event.

mod kel_fixtures;

use std::error::Error;
use std::future::Future;
use std::io;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use bombay::MailboxCapacity;
use bombay::actors::external::{Outcome, Service};
use bombay::behavior::OwnedItem;
use bombay::durable::{Entities, StoreConfig};
use bombay::prelude::*;
use bombay::remote::OperationMutability;
use bombay::testing::{CapabilityHost, PendingCapability, capability_host};
use kel_fixtures::{
    WitnessKey, WitnessSet, committed_record, controller_key, digest_seal, inception, interaction,
    signed_frame, subject_of, witness_key, witness_pair,
};
use keri_codec::SerializedEvent;
use mnesis_inmemory::InMemoryStore;
use mnesis_store::Store;
use selo_actors::{
    ClockFault, EscrowEviction, EscrowLimits, EvictExpired, InMemoryEscrowStore,
    InMemoryEscrowTable, InMemoryReceiptStore, InMemoryReceiptTable, KelCborCodec, KelCommitGate,
    KelCommitRefusal, KelEntity, KelEventLimit, KelRejection, ReadReceipt, ReceiptCoordinate,
    ReceiptLookup, SoftwareWitnessSigner, StoreFault, StoreInstant, WitnessActor,
    WitnessAdmissionPolicy, WitnessAnswer, WitnessClock, WitnessCommitTerms, WitnessIngress,
    WitnessKelEvent, WitnessReceipting, WitnessTicket, WitnessedKelEvent, WitnessingRefusal,
    WitnessingUncertainty,
};
use selo_bombay::{EscrowCause, WITNESS_PROTOCOL, WitnessAck, WitnessRefusal};
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use selo_verify::{VerificationPolicy, Verifier};
use tokio::sync::Barrier;
use tokio::sync::mpsc::Receiver;
use tokio::sync::mpsc::error::TryRecvError;
use tokio::task::JoinHandle;
use tokio::time::timeout;

type TestOutcome = Result<(), Box<dyn Error>>;

type Witnessed = Outcome<WitnessKelEvent, WitnessingUncertainty>;

/// One witnessing operation the witness started and the test has yet to settle.
type Held = PendingCapability<WitnessKelEvent, WitnessingUncertainty>;

/// A submission whose answer is awaited on another task.
type Submitted = JoinHandle<Result<WitnessAnswer, LocalCallError>>;

/// Stops the application a witness runs on.
type Stop = Pin<Box<dyn Future<Output = TestOutcome>>>;

const RECEIVED: StoreInstant = StoreInstant::from_unix_millis(1_700_000_000_000);

const DIGEST: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

async fn within<Work: Future>(work: Work) -> Result<Work::Output, Box<dyn Error>> {
    Ok(timeout(Duration::from_secs(10), work).await?)
}

fn clock_at_the_received_time() -> Result<StoreInstant, ClockFault> {
    StoreInstant::at(UNIX_EPOCH + Duration::from_millis(RECEIVED.unix_millis()))
}

/// A clock set a nanosecond before the epoch, which no store instant can name.
fn clock_before_the_epoch() -> Result<StoreInstant, ClockFault> {
    StoreInstant::at(UNIX_EPOCH - Duration::from_nanos(1))
}

fn submit(ingress: &ActorRef<WitnessIngress>, frame: &CesrFrame) -> Submitted {
    let (ingress, frame) = (ingress.clone(), frame.clone());
    tokio::spawn(async move { ingress.submit(frame).await })
}

async fn answer_of(submitted: Submitted) -> Result<WitnessAnswer, Box<dyn Error>> {
    Ok(within(submitted).await???)
}

fn escrowed(cause: EscrowCause) -> WitnessAck {
    WitnessAck::Escrowed { cause }
}

/// The frame of an inception by the controller key of `seed`, with the witness of seed 40.
fn inception_frame(seed: u8) -> Result<CesrFrame, Box<dyn Error>> {
    let witness = witness_key(40)?;
    let (current, next) = (
        controller_key(seed)?,
        controller_key(seed.wrapping_add(100))?,
    );
    let icp = inception(&current, &next, WitnessSet::of(&[&witness], 1))?;
    signed_frame(&icp, &current, &[])
}

/// A witness whose witnessing operations wait for the test to settle them, on an application
/// that runs two operations at once.
struct Scripted {
    ingress: ActorRef<WitnessIngress>,
    started: Receiver<Held>,
    stop: Stop,
}

async fn scripted(clock: WitnessClock) -> Result<Scripted, Box<dyn Error>> {
    let capacity = MailboxCapacity::new(2)?;
    let CapabilityHost { sender, requests } = capability_host(capacity);
    let app = within(
        App::new()
            .mailbox_capacity(capacity)
            .actor(
                WitnessActor::new(capacity)
                    .stop_on_shutdown()
                    .with_interpreter(move || sender.clone()),
            )
            .actor_with(move |ctx| {
                WitnessIngress::new(ctx.actor::<StopOnShutdown<WitnessActor>, _>(), clock)
            })
            .start(),
    )
    .await??;
    Ok(Scripted {
        ingress: app.actor::<WitnessIngress, _>(),
        started: requests,
        stop: Box::pin(async move {
            within(app.shutdown()).await??;
            Ok(())
        }),
    })
}

impl Scripted {
    /// The next operation the witness started.
    async fn next_started(&mut self) -> Result<Held, Box<dyn Error>> {
        within(self.started.recv())
            .await?
            .ok_or_else(|| "the witness dropped its pipeline".into())
    }

    fn nothing_started(&mut self) -> bool {
        matches!(self.started.try_recv(), Err(TryRecvError::Empty))
    }
}

fn settled(sent: Result<(), Witnessed>) -> TestOutcome {
    sent.map_err(|_unread| "the witness stopped waiting for its operation".into())
}

fn complete(held: Held, ack: WitnessAck) -> TestOutcome {
    let ticket = held.operation().ticket;
    settled(held.complete(WitnessedKelEvent { ticket, ack }))
}

#[tokio::test]
async fn submission_runs_as_one_operation_stamped_with_the_ingress_clock() -> TestOutcome {
    let frame = inception_frame(1)?;
    let mut witness = scripted(clock_at_the_received_time).await?;

    let submitted = submit(&witness.ingress, &frame);
    let held = witness.next_started().await?;
    let operation = held.operation().clone();
    complete(held, escrowed(EscrowCause::PartialSignatures))?;
    let answer = answer_of(submitted).await?;

    assert_eq!(
        operation,
        WitnessKelEvent {
            ticket: WitnessTicket::new(0),
            frame,
            received_at: RECEIVED,
        }
    );
    assert_eq!(answer, Ok(escrowed(EscrowCause::PartialSignatures)));
    witness.stop.await
}

#[tokio::test]
async fn answers_reach_their_own_submitters_when_events_settle_out_of_order() -> TestOutcome {
    let (first_frame, second_frame) = (inception_frame(1)?, inception_frame(2)?);
    let mut witness = scripted(clock_at_the_received_time).await?;
    let first = submit(&witness.ingress, &first_frame);
    let first_held = witness.next_started().await?;
    let second = submit(&witness.ingress, &second_frame);
    let second_held = witness.next_started().await?;
    let started = [
        first_held.operation().clone(),
        second_held.operation().clone(),
    ];

    complete(second_held, escrowed(EscrowCause::OutOfOrder))?;
    let second_answer = answer_of(second).await?;
    let first_still_waits = !first.is_finished();
    complete(first_held, escrowed(EscrowCause::UnanchoredDelegation))?;
    let first_answer = answer_of(first).await?;

    assert_eq!(
        started,
        [
            WitnessKelEvent {
                ticket: WitnessTicket::new(0),
                frame: first_frame,
                received_at: RECEIVED,
            },
            WitnessKelEvent {
                ticket: WitnessTicket::new(1),
                frame: second_frame,
                received_at: RECEIVED,
            },
        ]
    );
    assert_eq!(second_answer, Ok(escrowed(EscrowCause::OutOfOrder)));
    assert!(first_still_waits);
    assert_eq!(
        first_answer,
        Ok(escrowed(EscrowCause::UnanchoredDelegation))
    );
    witness.stop.await
}

#[tokio::test]
async fn submission_past_the_in_flight_limit_is_refused_while_the_held_ones_still_answer()
-> TestOutcome {
    let frame = inception_frame(1)?;
    let mut witness = scripted(clock_at_the_received_time).await?;
    let first = submit(&witness.ingress, &frame);
    let first_held = witness.next_started().await?;
    let second = submit(&witness.ingress, &frame);
    let second_held = witness.next_started().await?;

    let third_answer = answer_of(submit(&witness.ingress, &frame)).await?;
    let third_never_started = witness.nothing_started();
    complete(first_held, escrowed(EscrowCause::OutOfOrder))?;
    complete(second_held, escrowed(EscrowCause::PartialSignatures))?;

    assert_eq!(third_answer, Err(WitnessRefusal::Unavailable));
    assert!(third_never_started);
    assert_eq!(
        answer_of(first).await?,
        Ok(escrowed(EscrowCause::OutOfOrder))
    );
    assert_eq!(
        answer_of(second).await?,
        Ok(escrowed(EscrowCause::PartialSignatures))
    );
    witness.stop.await
}

#[tokio::test]
async fn settled_event_frees_its_place_for_the_next_submission() -> TestOutcome {
    let frame = inception_frame(1)?;
    let mut witness = scripted(clock_at_the_received_time).await?;
    let first = submit(&witness.ingress, &frame);
    let first_held = witness.next_started().await?;
    let second = submit(&witness.ingress, &frame);
    let second_held = witness.next_started().await?;
    complete(first_held, escrowed(EscrowCause::OutOfOrder))?;
    answer_of(first).await??;

    let third = submit(&witness.ingress, &frame);
    let third_held = witness.next_started().await?;
    let third_ticket = third_held.operation().ticket;
    complete(third_held, escrowed(EscrowCause::UnanchoredDelegation))?;
    complete(second_held, escrowed(EscrowCause::PartialSignatures))?;

    assert_eq!(third_ticket, WitnessTicket::new(2));
    assert_eq!(
        answer_of(third).await?,
        Ok(escrowed(EscrowCause::UnanchoredDelegation))
    );
    assert_eq!(
        answer_of(second).await?,
        Ok(escrowed(EscrowCause::PartialSignatures))
    );
    witness.stop.await
}

#[tokio::test]
async fn refused_event_is_answered_with_the_refusal_as_the_wire_tells_it() -> TestOutcome {
    let recorded = EventSaid::parse(DIGEST)?;
    let duplicity = KelRejection::Duplicity {
        sn: SequenceNo::new(1),
        recorded: recorded.clone(),
    };
    let mut witness = scripted(clock_at_the_received_time).await?;
    let submitted = submit(&witness.ingress, &inception_frame(1)?);
    let held = witness.next_started().await?;

    settled(
        held.reject(WitnessingRefusal::Commit(KelCommitRefusal::Rejected(
            duplicity,
        ))),
    )?;

    assert_eq!(
        answer_of(submitted).await?,
        Err(WitnessRefusal::Duplicitous { recorded })
    );
    witness.stop.await
}

#[tokio::test]
async fn event_whose_receipt_may_be_kept_is_answered_as_an_uncertain_commit() -> TestOutcome {
    let fault = StoreFault::new(io::Error::other("scripted"));
    let mut witness = scripted(clock_at_the_received_time).await?;
    let submitted = submit(&witness.ingress, &inception_frame(1)?);
    let held = witness.next_started().await?;

    settled(held.uncertain(WitnessingUncertainty::Receipt(fault)))?;

    assert_eq!(
        answer_of(submitted).await?,
        Err(WitnessRefusal::CommitUncertain)
    );
    witness.stop.await
}

#[tokio::test]
async fn submission_the_clock_cannot_stamp_is_refused_before_any_operation_starts() -> TestOutcome {
    let mut witness = scripted(clock_before_the_epoch).await?;

    let answer = answer_of(submit(&witness.ingress, &inception_frame(1)?)).await?;

    assert_eq!(answer, Err(WitnessRefusal::Unavailable));
    assert!(witness.nothing_started());
    witness.stop.await
}

#[tokio::test]
async fn answer_carrying_a_ticket_nobody_holds_reaches_no_submitter() -> TestOutcome {
    let frame = inception_frame(1)?;
    let mut witness = scripted(clock_at_the_received_time).await?;
    let first = submit(&witness.ingress, &frame);
    let first_held = witness.next_started().await?;
    let second = submit(&witness.ingress, &frame);
    let second_held = witness.next_started().await?;

    settled(first_held.complete(WitnessedKelEvent {
        ticket: WitnessTicket::new(7),
        ack: escrowed(EscrowCause::UnanchoredDelegation),
    }))?;
    complete(second_held, escrowed(EscrowCause::OutOfOrder))?;
    let second_answer = answer_of(second).await?;
    let first_still_waits = !first.is_finished();
    witness.stop.await?;
    let first_ended = within(first).await??;

    assert_eq!(second_answer, Ok(escrowed(EscrowCause::OutOfOrder)));
    assert!(first_still_waits);
    assert!(
        matches!(first_ended, Err(LocalCallError::Unanswered)),
        "the first submitter was told {first_ended:?}"
    );
    Ok(())
}

#[test]
fn ingress_serves_the_witness_protocol_and_submitting_is_a_command() {
    assert_eq!(
        <WitnessIngress as RemoteProtocol>::PROTOCOL,
        WITNESS_PROTOCOL
    );
    assert_eq!(
        <WitnessIngress as RemoteProtocol>::operation_mutability("submit"),
        Some(OperationMutability::Mutating)
    );
}

type Gate = KelCommitGate<Entities<KelEntity, InMemoryStore, KelCborCodec>>;

type StorageApp = RunningApp<(
    StopOnShutdown<InMemoryEscrowTable>,
    (StopOnShutdown<InMemoryReceiptTable>, ()),
)>;

/// The witness of seed 40 over hosted logs and the in-memory receipt and escrow stores.
struct Witnessing {
    ingress: ActorRef<WitnessIngress>,
    logs: Entities<KelEntity, InMemoryStore, KelCborCodec>,
    receipts: InMemoryReceiptStore,
    escrow: InMemoryEscrowStore,
    stop: Stop,
}

async fn witnessing() -> Result<Witnessing, Box<dyn Error>> {
    let limits = EscrowLimits {
        per_controller: NonZeroU32::new(4).ok_or("zero quota")?,
        total: NonZeroU32::new(16).ok_or("zero cap")?,
        time_to_live: Duration::from_secs(60),
    };
    let storage: StorageApp = within(
        App::new()
            .actor(InMemoryReceiptTable::default().stop_on_shutdown())
            .actor(InMemoryEscrowTable::new(limits).stop_on_shutdown())
            .start(),
    )
    .await??;
    let receipts = InMemoryReceiptStore::new(
        storage
            .endpoint::<StopOnShutdown<InMemoryReceiptTable>, _>()
            .ok_or("the receipt table is not a single actor")?,
    );
    let escrow = InMemoryEscrowStore::new(
        storage
            .endpoint::<StopOnShutdown<InMemoryEscrowTable>, _>()
            .ok_or("the escrow table is not a single actor")?,
    );
    let terms = WitnessCommitTerms {
        witness: witness_key(40)?.aid,
        admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
        event_limit: KelEventLimit::new(NonZeroU32::MAX),
    };
    let signer = SoftwareWitnessSigner::new(witness_pair(40)?)?;
    let capacity = MailboxCapacity::new(16)?;
    let config = StoreConfig::new(Store::new(InMemoryStore::new())).codec(KelCborCodec::default());
    let (kept, parked) = (receipts.clone(), escrow.clone());
    let app = within(
        App::new()
            .mailbox_capacity(capacity)
            .store(config)
            .actor(KelEntity)
            .actor_with(move |ctx| {
                let pipeline = WitnessReceipting {
                    gate: Gate::new(ctx.entities::<KelEntity, _>(), terms),
                    signer,
                    receipts: kept,
                    escrow: parked,
                };
                WitnessActor::new(capacity)
                    .stop_on_shutdown()
                    .with_interpreter(move || pipeline.clone())
            })
            .actor_with(|ctx| {
                WitnessIngress::new(
                    ctx.actor::<StopOnShutdown<WitnessActor>, _>(),
                    clock_at_the_received_time,
                )
            })
            .start(),
    )
    .await??;
    Ok(Witnessing {
        ingress: app.actor::<WitnessIngress, _>(),
        logs: app.entities::<KelEntity, _>(),
        receipts,
        escrow,
        stop: Box::pin(async move {
            within(app.shutdown()).await??;
            within(storage.shutdown()).await??;
            Ok(())
        }),
    })
}

/// What a store completed `operation` with.
async fn completed<Backend, Operation>(
    backend: &mut Backend,
    operation: Operation,
) -> Result<Operation::Accepted, Box<dyn Error>>
where
    Backend: Service<Operation, StoreFault>,
    Operation: OwnedItem,
    Operation::Rejection: std::fmt::Debug,
{
    match within(Backend::run(backend.prepare(), operation)).await? {
        Outcome::Completed(accepted) => Ok(accepted),
        Outcome::Rejected { reason, .. } => {
            Err(format!("the store must answer, and refused: {reason:?}").into())
        }
        Outcome::Uncertain { reason, .. } => {
            Err(format!("the store must answer, and is uncertain: {reason:?}").into())
        }
    }
}

fn said_of(event: &SerializedEvent) -> EventSaid {
    EventSaid::new(event.said().clone())
}

/// One identifier's inception with the witness as its only witness, as submitted and as a
/// verifier reads it once the witness has receipted it.
struct Incepted {
    subject: ControllerAid,
    icp: SerializedEvent,
    icp_frame: CesrFrame,
    receipted_icp: CesrFrame,
}

fn incepted(witness: &WitnessKey, seed: u8) -> Result<Incepted, Box<dyn Error>> {
    let (current, next) = (
        controller_key(seed)?,
        controller_key(seed.wrapping_add(100))?,
    );
    let icp = inception(&current, &next, WitnessSet::of(&[witness], 1))?;
    Ok(Incepted {
        subject: subject_of(&icp),
        icp_frame: signed_frame(&icp, &current, &[])?,
        receipted_icp: signed_frame(&icp, &current, &[witness.receipt(&icp, 0)?])?,
        icp,
    })
}

/// The receipt an answer carries, once the verifier accepts it as `witness`'s receipt of
/// `log`'s inception.
fn verified_receipt(
    answer: WitnessAnswer,
    witness: &WitnessKey,
    log: &Incepted,
) -> Result<CesrFrame, Box<dyn Error>> {
    let receipt = match answer {
        Ok(WitnessAck::Receipted { receipt }) => receipt,
        Ok(WitnessAck::Escrowed { cause }) => {
            return Err(format!("the event must be receipted, and waits on {cause:?}").into());
        }
        Err(refusal) => {
            return Err(format!("the event must be receipted, and was refused: {refusal}").into());
        }
    };
    let verifier = Verifier::new(VerificationPolicy::standard());
    let verified_log = verifier.verify_kel_stream(log.receipted_icp.as_bytes())?;
    let inception = verified_log.event_at(0).ok_or("no verified inception")?;
    let checked = verifier.verify_detached_receipt(inception, receipt.as_bytes())?;
    if checked.witness_aids() != [witness.prefix()] {
        return Err("the receipt is not the witness's".into());
    }
    Ok(receipt)
}

#[tokio::test]
async fn fresh_event_is_answered_with_the_receipt_the_witness_keeps() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness, 1)?;
    let host = witnessing().await?;

    let answer = within(host.ingress.submit(log.icp_frame.clone())).await??;

    let receipt = verified_receipt(answer, &witness, &log)?;
    let coordinate = ReceiptCoordinate {
        subject: log.subject.clone(),
        sn: SequenceNo::new(0),
        event_said: said_of(&log.icp),
    };
    assert_eq!(
        completed(&mut host.receipts.clone(), ReadReceipt { coordinate }).await?,
        ReceiptLookup::Present { receipt }
    );
    assert_eq!(
        within(host.logs.get(log.subject.clone()).state())
            .await??
            .records(),
        [committed_record(&log.icp, 0, &log.icp_frame)]
    );
    host.stop.await
}

#[tokio::test]
async fn event_past_the_next_sequence_number_is_answered_as_parked_at_the_ingress_clock()
-> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness, 1)?;
    let early = interaction(&log.icp, &log.subject, 2, vec![])?;
    let early_frame = signed_frame(&early, &controller_key(1)?, &[])?;
    let host = witnessing().await?;
    within(host.ingress.submit(log.icp_frame.clone())).await???;

    let answer = within(host.ingress.submit(early_frame)).await??;

    let last_living = StoreInstant::from_unix_millis(RECEIVED.unix_millis() + 59_999);
    let expiry = StoreInstant::from_unix_millis(RECEIVED.unix_millis() + 60_000);
    let mut escrow = host.escrow.clone();
    assert_eq!(answer, Ok(escrowed(EscrowCause::OutOfOrder)));
    assert_eq!(
        completed(&mut escrow, EvictExpired { now: last_living }).await?,
        EscrowEviction { evicted: 0 }
    );
    assert_eq!(
        completed(&mut escrow, EvictExpired { now: expiry }).await?,
        EscrowEviction { evicted: 1 }
    );
    host.stop.await
}

#[tokio::test]
async fn second_event_for_a_committed_position_is_refused_naming_the_recorded_event() -> TestOutcome
{
    let witness = witness_key(40)?;
    let log = incepted(&witness, 1)?;
    let key = controller_key(1)?;
    let first = interaction(&log.icp, &log.subject, 1, vec![digest_seal(b"first")?])?;
    let rival = interaction(&log.icp, &log.subject, 1, vec![digest_seal(b"rival")?])?;
    let host = witnessing().await?;
    within(host.ingress.submit(log.icp_frame.clone())).await???;
    within(host.ingress.submit(signed_frame(&first, &key, &[])?)).await???;

    let answer = within(host.ingress.submit(signed_frame(&rival, &key, &[])?)).await??;

    assert_eq!(
        answer,
        Err(WitnessRefusal::Duplicitous {
            recorded: said_of(&first)
        })
    );
    host.stop.await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn submissions_made_together_are_each_answered_with_the_receipt_of_their_own_event()
-> TestOutcome {
    const SUBMITTERS: u8 = 8;
    let witness = witness_key(40)?;
    let logs = (1..=SUBMITTERS)
        .map(|seed| incepted(&witness, seed))
        .collect::<Result<Vec<_>, _>>()?;
    let host = witnessing().await?;
    let together = Arc::new(Barrier::new(usize::from(SUBMITTERS)));

    let submitted = logs
        .iter()
        .map(|log| {
            let (ingress, frame) = (host.ingress.clone(), log.icp_frame.clone());
            let together = Arc::clone(&together);
            tokio::spawn(async move {
                together.wait().await;
                ingress.submit(frame).await
            })
        })
        .collect::<Vec<Submitted>>();

    for (log, submitted) in logs.iter().zip(submitted) {
        let receipt = verified_receipt(answer_of(submitted).await?, &witness, log)?;
        let coordinate = ReceiptCoordinate {
            subject: log.subject.clone(),
            sn: SequenceNo::new(0),
            event_said: said_of(&log.icp),
        };
        assert_eq!(
            completed(&mut host.receipts.clone(), ReadReceipt { coordinate }).await?,
            ReceiptLookup::Present { receipt }
        );
    }
    host.stop.await
}
