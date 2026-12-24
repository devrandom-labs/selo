//! What one witness does with a submitted key event, over logs a Bombay application hosts
//! and the in-memory receipt and escrow stores: the event is committed, its receipt signed
//! and kept, or the event is parked, and every failure names the step it stopped at.

mod kel_fixtures;

use std::error::Error;
use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::OwnedItem;
use bombay::durable::{ConfiguredStore, Entities, StoreConfig};
use bombay::prelude::*;
use bombay::{HostedAggregate, RunningApp};
use bytes::Bytes;
use cesr_stream::FrameRejectReason;
use kel_fixtures::{
    RotationSpec, WitnessKey, WitnessSet, committed_record, controller_key, delegated_inception,
    digest_seal, inception, interaction, rotation, signed_frame, subject_of, witness_key,
    witness_pair,
};
use keri_codec::{ParsedFrameError, SerializedEvent};
use mnesis_inmemory::InMemoryStore;
use mnesis_store::Store;
use selo_actors::{
    CommitKelEvent, EscrowEviction, EscrowLimits, EscrowParkRefusal, EscrowSlot, EvictExpired,
    InMemoryEscrowStore, InMemoryEscrowTable, InMemoryReceiptStore, InMemoryReceiptTable,
    KelCborCodec, KelCommitGate, KelCommitRefusal, KelCommitUncertainty, KelEntity, KelEventLimit,
    KelRejection, ParkEvent, ParkedEvent, PlaceReceipt, ReadParked, ReadReceipt, ReceiptCoordinate,
    ReceiptLookup, ReceiptPlacement, ReceiptPlacementRefusal, ReceiptSupersessionRefusal,
    SoftwareWitnessSigner, StoreFault, StoreInstant, SupersedeReceipt, WitnessAdmissionPolicy,
    WitnessCommitTerms, WitnessKelEvent, WitnessReceipting, WitnessSigningRefusal, WitnessTicket,
    WitnessingRefusal, WitnessingUncertainty,
};
use selo_bombay::{EscrowCause, WitnessAck, WitnessRefusal};
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use selo_verify::{VerificationPolicy, Verifier, VerifyError};
use tokio::time::timeout;

type TestOutcome = Result<(), Box<dyn Error>>;

type WitnessApp = RunningApp<
    (
        StopOnShutdown<InMemoryEscrowTable>,
        (
            StopOnShutdown<InMemoryReceiptTable>,
            (HostedAggregate<KelEntity, InMemoryStore, KelCborCodec>, ()),
        ),
    ),
    ConfiguredStore<InMemoryStore, KelCborCodec>,
>;

type Gate = KelCommitGate<Entities<KelEntity, InMemoryStore, KelCborCodec>>;

type Witnessed = Outcome<WitnessKelEvent, WitnessingUncertainty>;

const TICKET: WitnessTicket = WitnessTicket::new(7);

const RECEIVED: StoreInstant = StoreInstant::from_unix_millis(1_700_000_000_000);

async fn within<Work: Future>(work: Work) -> Result<Work::Output, Box<dyn Error>> {
    Ok(timeout(Duration::from_secs(10), work).await?)
}

/// Run `operation` on `backend`, the one way an actor's interpreter runs it.
async fn settle<Backend, Operation, Uncertainty>(
    backend: &mut Backend,
    operation: Operation,
) -> Result<Outcome<Operation, Uncertainty>, Box<dyn Error>>
where
    Backend: Service<Operation, Uncertainty>,
    Operation: OwnedItem,
{
    // A witnessed event runs as one future of 18 KiB, which stays off the test's stack.
    within(Box::pin(Backend::run(backend.prepare(), operation))).await
}

/// What a backend completed `operation` with.
async fn completed<Backend, Operation>(
    backend: &mut Backend,
    operation: Operation,
) -> Result<Operation::Accepted, Box<dyn Error>>
where
    Backend: Service<Operation, StoreFault>,
    Operation: OwnedItem,
    Operation::Rejection: std::fmt::Debug,
{
    match settle(backend, operation).await? {
        Outcome::Completed(accepted) => Ok(accepted),
        Outcome::Rejected { reason, .. } => {
            Err(format!("the store must answer, and refused: {reason:?}").into())
        }
        Outcome::Uncertain { reason, .. } => {
            Err(format!("the store must answer, and is uncertain: {reason:?}").into())
        }
    }
}

fn submission(frame: &CesrFrame) -> WitnessKelEvent {
    WitnessKelEvent {
        ticket: TICKET,
        frame: frame.clone(),
        received_at: RECEIVED,
    }
}

fn said_of(event: &SerializedEvent) -> EventSaid {
    EventSaid::new(event.said().clone())
}

fn coordinate_of(subject: &ControllerAid, sn: u128, event: &SerializedEvent) -> ReceiptCoordinate {
    ReceiptCoordinate {
        subject: subject.clone(),
        sn: SequenceNo::new(sn),
        event_said: said_of(event),
    }
}

/// The receipt an event was answered with, once it is committed and receipted.
fn receipted(witnessed: Witnessed) -> Result<CesrFrame, Box<dyn Error>> {
    match witnessed {
        Outcome::Completed(answer) if answer.ticket != TICKET => {
            Err(format!("the answer is for ticket {:?}", answer.ticket).into())
        }
        Outcome::Completed(answer) => match answer.ack {
            WitnessAck::Receipted { receipt } => Ok(receipt),
            WitnessAck::Escrowed { cause } => {
                Err(format!("the event must be receipted, and waits on {cause:?}").into())
            }
        },
        Outcome::Rejected { reason, .. } => {
            Err(format!("the event must be receipted, and was refused: {reason:?}").into())
        }
        Outcome::Uncertain { reason, .. } => {
            Err(format!("the event must be receipted, and is uncertain: {reason:?}").into())
        }
    }
}

/// What a parked event was answered as waiting on.
fn escrowed(witnessed: Witnessed) -> Result<EscrowCause, Box<dyn Error>> {
    match witnessed {
        Outcome::Completed(answer) if answer.ticket != TICKET => {
            Err(format!("the answer is for ticket {:?}", answer.ticket).into())
        }
        Outcome::Completed(answer) => match answer.ack {
            WitnessAck::Escrowed { cause } => Ok(cause),
            WitnessAck::Receipted { receipt } => {
                Err(format!("the event must be parked, and was receipted: {receipt:?}").into())
            }
        },
        Outcome::Rejected { reason, .. } => {
            Err(format!("the event must be parked, and was refused: {reason:?}").into())
        }
        Outcome::Uncertain { reason, .. } => {
            Err(format!("the event must be parked, and is uncertain: {reason:?}").into())
        }
    }
}

/// A refused submission: the operation handed back, and why it was refused.
struct Refused {
    operation: WitnessKelEvent,
    reason: WitnessingRefusal,
}

fn refused(witnessed: Witnessed) -> Result<Refused, Box<dyn Error>> {
    match witnessed {
        Outcome::Rejected { operation, reason } => Ok(Refused { operation, reason }),
        Outcome::Completed(answer) => {
            Err(format!("the event must be refused, and was answered {answer:?}").into())
        }
        Outcome::Uncertain { reason, .. } => {
            Err(format!("the event must be refused, and is uncertain: {reason:?}").into())
        }
    }
}

/// A submission the witness cannot answer for: the operation handed back, and why.
struct Unsure {
    operation: WitnessKelEvent,
    reason: WitnessingUncertainty,
}

fn unsure(witnessed: Witnessed) -> Result<Unsure, Box<dyn Error>> {
    match witnessed {
        Outcome::Uncertain { operation, reason } => Ok(Unsure { operation, reason }),
        Outcome::Completed(answer) => {
            Err(format!("the event must be uncertain, and was answered {answer:?}").into())
        }
        Outcome::Rejected { reason, .. } => {
            Err(format!("the event must be uncertain, and was refused: {reason:?}").into())
        }
    }
}

fn roomy() -> Result<EscrowLimits, Box<dyn Error>> {
    Ok(EscrowLimits {
        per_controller: NonZeroU32::new(4).ok_or("zero quota")?,
        total: NonZeroU32::new(16).ok_or("zero cap")?,
        time_to_live: Duration::from_secs(60),
    })
}

/// One application hosting a witness's logs, receipts and escrow.
struct Hosting {
    app: WitnessApp,
    receipts: InMemoryReceiptStore,
    escrow: InMemoryEscrowStore,
}

async fn hosting(limits: EscrowLimits) -> Result<Hosting, Box<dyn Error>> {
    let config = StoreConfig::new(Store::new(InMemoryStore::new())).codec(KelCborCodec::default());
    let app: WitnessApp = within(
        App::new()
            .store(config)
            .actor(KelEntity)
            .actor(InMemoryReceiptTable::default().stop_on_shutdown())
            .actor(InMemoryEscrowTable::new(limits).stop_on_shutdown())
            .start(),
    )
    .await??;
    let receipts = app
        .endpoint::<StopOnShutdown<InMemoryReceiptTable>, _>()
        .ok_or("the receipt table is not a single actor")?;
    let escrow = app
        .endpoint::<StopOnShutdown<InMemoryEscrowTable>, _>()
        .ok_or("the escrow table is not a single actor")?;
    Ok(Hosting {
        receipts: InMemoryReceiptStore::new(receipts),
        escrow: InMemoryEscrowStore::new(escrow),
        app,
    })
}

type Pipeline<Receipts = InMemoryReceiptStore, Escrow = InMemoryEscrowStore> =
    WitnessReceipting<Gate, SoftwareWitnessSigner, Receipts, Escrow>;

impl Hosting {
    /// The gate the witness of `seed` commits through, committing only events that name it.
    fn gate(&self, seed: u8) -> Result<Gate, Box<dyn Error>> {
        Ok(KelCommitGate::new(
            self.app.entities::<KelEntity, _>(),
            WitnessCommitTerms {
                witness: witness_key(seed)?.aid,
                admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
                event_limit: KelEventLimit::new(NonZeroU32::MAX),
            },
        ))
    }

    /// The witness of `seed`, receipting with this application's stores.
    fn witness(&self, seed: u8) -> Result<Pipeline, Box<dyn Error>> {
        Ok(WitnessReceipting {
            gate: self.gate(seed)?,
            signer: SoftwareWitnessSigner::new(witness_pair(seed)?)?,
            receipts: self.receipts.clone(),
            escrow: self.escrow.clone(),
        })
    }

    async fn receipt_at(
        &self,
        coordinate: ReceiptCoordinate,
    ) -> Result<ReceiptLookup, Box<dyn Error>> {
        completed(&mut self.receipts.clone(), ReadReceipt { coordinate }).await
    }

    async fn parked_under(
        &self,
        awaited: &ControllerAid,
    ) -> Result<Vec<ParkedEvent>, Box<dyn Error>> {
        let awaited = awaited.clone();
        let parked = match settle(&mut self.escrow.clone(), ReadParked { awaited }).await? {
            Outcome::Completed(parked) => parked,
            Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => {
                return Err(format!("the escrow must answer, and failed: {reason:?}").into());
            }
        };
        Ok(parked.events)
    }

    async fn log_of(
        &self,
        subject: &ControllerAid,
    ) -> Result<selo_actors::KelAggregateState, Box<dyn Error>> {
        Ok(within(self.app.entity::<KelEntity, _>(subject.clone()).state()).await??)
    }

    async fn stop(self) -> TestOutcome {
        within(self.app.shutdown()).await??;
        Ok(())
    }
}

/// One identifier incepted with the witness of seed 40 as its only witness, and its first
/// interaction.
struct Incepted {
    subject: ControllerAid,
    icp: SerializedEvent,
    icp_frame: CesrFrame,
    receipted_icp: CesrFrame,
    ixn: SerializedEvent,
    ixn_frame: CesrFrame,
}

fn incepted(witness: &WitnessKey) -> Result<Incepted, Box<dyn Error>> {
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let icp = inception(&current, &next, WitnessSet::of(&[witness], 1))?;
    let subject = subject_of(&icp);
    let ixn = interaction(&icp, &subject, 1, vec![digest_seal(b"first")?])?;
    Ok(Incepted {
        icp_frame: signed_frame(&icp, &current, &[])?,
        receipted_icp: signed_frame(&icp, &current, &[witness.receipt(&icp, 0)?])?,
        ixn_frame: signed_frame(&ixn, &current, &[])?,
        subject,
        icp,
        ixn,
    })
}

/// The interaction at sequence number `sn` that skips the one before it.
fn early_interaction(log: &Incepted, sn: u128) -> Result<SerializedEvent, Box<dyn Error>> {
    interaction(&log.ixn, &log.subject, sn, vec![])
}

#[tokio::test]
async fn fresh_event_is_committed_and_its_verified_receipt_kept() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let host = hosting(roomy()?).await?;
    let mut pipeline = host.witness(40)?;

    let receipt = receipted(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;

    let verifier = Verifier::new(VerificationPolicy::standard());
    let verified_log = verifier.verify_kel_stream(log.receipted_icp.as_bytes())?;
    let inception = verified_log.event_at(0).ok_or("no verified inception")?;
    let checked = verifier.verify_detached_receipt(inception, receipt.as_bytes())?;
    assert_eq!(checked.witness_aids(), [witness.prefix()]);
    assert_eq!(
        host.receipt_at(coordinate_of(&log.subject, 0, &log.icp))
            .await?,
        ReceiptLookup::Present { receipt }
    );
    assert_eq!(
        host.log_of(&log.subject).await?.records(),
        [committed_record(&log.icp, 0, &log.icp_frame)]
    );
    host.stop().await
}

#[tokio::test]
async fn receipt_kept_first_for_an_event_is_the_one_every_submission_is_answered_with()
-> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let host = hosting(roomy()?).await?;
    let kept_first = log.ixn_frame.clone();
    let placed = completed(
        &mut host.receipts.clone(),
        PlaceReceipt {
            coordinate: coordinate_of(&log.subject, 0, &log.icp),
            branch_generation: 0,
            observed_log_generation: 0,
            receipt: kept_first.clone(),
        },
    )
    .await?;
    let mut pipeline = host.witness(40)?;

    let receipt = receipted(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;

    assert_eq!(placed, ReceiptPlacement::Stored);
    assert_eq!(receipt, kept_first);
    host.stop().await
}

#[tokio::test]
async fn event_past_the_next_sequence_number_is_parked_under_its_own_identifier() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let early = early_interaction(&log, 2)?;
    let early_frame = signed_frame(&early, &controller_key(1)?, &[])?;
    let host = hosting(roomy()?).await?;
    let mut pipeline = host.witness(40)?;
    receipted(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;

    let cause = escrowed(settle(&mut pipeline, submission(&early_frame)).await?)?;

    assert_eq!(cause, EscrowCause::OutOfOrder);
    assert_eq!(
        host.parked_under(&log.subject).await?,
        [ParkedEvent {
            slot: EscrowSlot {
                awaited: log.subject.clone(),
                sn: SequenceNo::new(2),
                event_said: said_of(&early),
            },
            cause: EscrowCause::OutOfOrder,
            frame: early_frame,
        }]
    );
    assert_eq!(host.log_of(&log.subject).await?.len(), 1);
    host.stop().await
}

#[tokio::test]
async fn parked_event_lives_from_the_time_it_was_submitted_at() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let early_frame = signed_frame(&early_interaction(&log, 2)?, &controller_key(1)?, &[])?;
    let host = hosting(roomy()?).await?;
    let mut pipeline = host.witness(40)?;
    receipted(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;
    escrowed(settle(&mut pipeline, submission(&early_frame)).await?)?;
    let submitted_at = RECEIVED.unix_millis();
    let last_living = StoreInstant::from_unix_millis(submitted_at + 59_999);
    let expiry = StoreInstant::from_unix_millis(submitted_at + 60_000);
    let mut escrow = host.escrow.clone();

    let before = completed(&mut escrow, EvictExpired { now: last_living }).await?;
    let at = completed(&mut escrow, EvictExpired { now: expiry }).await?;

    assert_eq!(before, EscrowEviction { evicted: 0 });
    assert_eq!(at, EscrowEviction { evicted: 1 });
    host.stop().await
}

#[tokio::test]
async fn delegated_inception_without_its_seal_is_parked_under_its_delegator() -> TestOutcome {
    let witness = witness_key(40)?;
    let (delegator_key, delegator_next) = (controller_key(20)?, controller_key(21)?);
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let witnesses = WitnessSet::of(&[&witness], 1);
    let delegator_icp = inception(&delegator_key, &delegator_next, witnesses.clone())?;
    let delegator = subject_of(&delegator_icp);
    let dip = delegated_inception(&delegator, &current, &next, witnesses)?;
    let delegate = subject_of(&dip);
    let dip_frame = signed_frame(&dip, &current, &[])?;
    let host = hosting(roomy()?).await?;
    let mut pipeline = host.witness(40)?;

    let cause = escrowed(settle(&mut pipeline, submission(&dip_frame)).await?)?;

    assert_eq!(cause, EscrowCause::UnanchoredDelegation);
    assert_eq!(
        host.parked_under(&delegator).await?,
        [ParkedEvent {
            slot: EscrowSlot {
                awaited: delegator.clone(),
                sn: SequenceNo::new(0),
                event_said: said_of(&dip),
            },
            cause: EscrowCause::UnanchoredDelegation,
            frame: dip_frame,
        }]
    );
    assert_eq!(host.parked_under(&delegate).await?, []);
    host.stop().await
}

#[tokio::test]
async fn event_past_the_awaited_identifiers_escrow_quota_is_refused_and_handed_back() -> TestOutcome
{
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let one = NonZeroU32::MIN;
    let host = hosting(EscrowLimits {
        per_controller: one,
        ..roomy()?
    })
    .await?;
    let controller = controller_key(1)?;
    let first_early = signed_frame(&early_interaction(&log, 2)?, &controller, &[])?;
    let second_early = signed_frame(&early_interaction(&log, 3)?, &controller, &[])?;
    let mut pipeline = host.witness(40)?;
    receipted(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;
    escrowed(settle(&mut pipeline, submission(&first_early)).await?)?;

    let refusal = refused(settle(&mut pipeline, submission(&second_early)).await?)?;

    assert!(
        matches!(
            refusal.reason,
            WitnessingRefusal::Escrow(EscrowParkRefusal::ControllerQuotaExceeded { limit })
                if limit == one
        ),
        "the identifier's one slot is taken, and the witness answered {:?}",
        refusal.reason
    );
    assert_eq!(refusal.reason.to_wire(), WitnessRefusal::QuotaExceeded);
    assert_eq!(refusal.operation, submission(&second_early));
    host.stop().await
}

#[tokio::test]
async fn bytes_that_are_not_a_key_event_are_refused_as_an_invalid_event() -> TestOutcome {
    let noise = CesrFrame::new(Bytes::from_static(b"not a key event"))?;
    let host = hosting(roomy()?).await?;
    let mut pipeline = host.witness(40)?;

    let refusal = refused(settle(&mut pipeline, submission(&noise)).await?)?;

    assert!(
        matches!(
            &refusal.reason,
            WitnessingRefusal::Commit(KelCommitRefusal::Rejected(KelRejection::Frame(
                VerifyError::Frame(fault)
            ))) if matches!(
                **fault,
                ParsedFrameError::Scan(FrameRejectReason::InvalidColdStart { byte: b'n' })
            )
        ),
        "the first byte opens no frame, and the witness answered {:?}",
        refusal.reason
    );
    assert_eq!(refusal.reason.to_wire(), WitnessRefusal::InvalidEvent);
    assert_eq!(refusal.operation, submission(&noise));
    host.stop().await
}

#[tokio::test]
async fn second_event_signed_for_a_committed_position_is_refused_as_duplicitous() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let rival = interaction(&log.icp, &log.subject, 1, vec![digest_seal(b"rival")?])?;
    let rival_frame = signed_frame(&rival, &controller_key(1)?, &[])?;
    let host = hosting(roomy()?).await?;
    let mut pipeline = host.witness(40)?;
    receipted(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;
    let first_receipt = receipted(settle(&mut pipeline, submission(&log.ixn_frame)).await?)?;

    let refusal = refused(settle(&mut pipeline, submission(&rival_frame)).await?)?;

    assert!(
        matches!(
            &refusal.reason,
            WitnessingRefusal::Commit(KelCommitRefusal::Rejected(KelRejection::Duplicity {
                sn,
                recorded
            })) if *sn == SequenceNo::new(1) && *recorded == said_of(&log.ixn)
        ),
        "the position holds the first interaction, and the witness answered {:?}",
        refusal.reason
    );
    assert_eq!(
        refusal.reason.to_wire(),
        WitnessRefusal::Duplicitous {
            recorded: said_of(&log.ixn)
        }
    );
    assert_eq!(
        host.receipt_at(coordinate_of(&log.subject, 1, &log.ixn))
            .await?,
        ReceiptLookup::Present {
            receipt: first_receipt
        }
    );
    host.stop().await
}

/// The rotation that recovers `log` at sequence number 1, superseding its interaction.
struct Recovery {
    rot: SerializedEvent,
    frame: CesrFrame,
}

fn recovery_of(log: &Incepted, witness: &WitnessKey) -> Result<Recovery, Box<dyn Error>> {
    let (revealed, next) = (controller_key(2)?, controller_key(3)?);
    let rot = rotation(RotationSpec {
        subject: &log.subject,
        prior: log.icp.said(),
        sn: 1,
        revealed: &revealed,
        next: &next,
        prior_witnesses: vec![witness.prefix()],
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    Ok(Recovery {
        frame: signed_frame(&rot, &revealed, &[])?,
        rot,
    })
}

#[tokio::test]
async fn recovery_rotation_replaces_the_receipt_of_the_interaction_it_superseded() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let recovery = recovery_of(&log, &witness)?;
    let host = hosting(roomy()?).await?;
    let mut pipeline = host.witness(40)?;
    receipted(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;
    receipted(settle(&mut pipeline, submission(&log.ixn_frame)).await?)?;

    let receipt = receipted(settle(&mut pipeline, submission(&recovery.frame)).await?)?;

    assert_eq!(
        host.receipt_at(coordinate_of(&log.subject, 1, &recovery.rot))
            .await?,
        ReceiptLookup::Present { receipt }
    );
    assert_eq!(
        host.receipt_at(coordinate_of(&log.subject, 1, &log.ixn))
            .await?,
        ReceiptLookup::OtherEventRecorded {
            recorded: said_of(&recovery.rot)
        }
    );
    host.stop().await
}

#[tokio::test]
async fn event_committed_without_a_receipt_is_receipted_when_it_is_submitted_again() -> TestOutcome
{
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let host = hosting(roomy()?).await?;
    let mut another_witnesss_signer = WitnessReceipting {
        signer: SoftwareWitnessSigner::new(witness_pair(41)?)?,
        ..host.witness(40)?
    };
    let mut pipeline = host.witness(40)?;

    let refusal = refused(settle(&mut another_witnesss_signer, submission(&log.icp_frame)).await?)?;
    let committed = host.log_of(&log.subject).await?.len();
    let unreceipted = host
        .receipt_at(coordinate_of(&log.subject, 0, &log.icp))
        .await?;
    let receipt = receipted(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;

    assert!(
        matches!(
            &refusal.reason,
            WitnessingRefusal::Signing(WitnessSigningRefusal::OtherWitness { proved_for })
                if *proved_for == witness.aid
        ),
        "the signer signs for another witness, and the witness answered {:?}",
        refusal.reason
    );
    assert_eq!(refusal.reason.to_wire(), WitnessRefusal::Unavailable);
    assert_eq!(committed, 1);
    assert_eq!(unreceipted, ReceiptLookup::Absent);
    assert_eq!(
        host.receipt_at(coordinate_of(&log.subject, 0, &log.icp))
            .await?,
        ReceiptLookup::Present { receipt }
    );
    host.stop().await
}

/// What a scripted backend failed with.
#[derive(Debug, thiserror::Error)]
#[error("the scripted backend failed")]
struct ScriptedFailure;

/// A gate that cannot say whether its write committed.
#[derive(Clone)]
struct UnresolvedGate;

impl Service<CommitKelEvent, KelCommitUncertainty> for UnresolvedGate {
    type Runner = ();

    fn prepare(&mut self) -> Self::Runner {}

    fn run(
        (): Self::Runner,
        operation: CommitKelEvent,
    ) -> impl Future<Output = Outcome<CommitKelEvent, KelCommitUncertainty>> + Send + 'static {
        ready(Outcome::Uncertain {
            operation,
            reason: KelCommitUncertainty::WriteUnresolved(StoreFault::new(ScriptedFailure)),
        })
    }
}

#[tokio::test]
async fn commit_the_gate_cannot_resolve_leaves_the_event_uncertain_and_hands_it_back() -> TestOutcome
{
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let host = hosting(roomy()?).await?;
    let real = host.witness(40)?;
    let mut pipeline = WitnessReceipting {
        gate: UnresolvedGate,
        signer: real.signer,
        receipts: real.receipts,
        escrow: real.escrow,
    };

    let doubt = unsure(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;

    assert!(
        matches!(
            doubt.reason,
            WitnessingUncertainty::Commit(KelCommitUncertainty::WriteUnresolved(_))
        ),
        "the gate's write is unresolved, and the witness answered {:?}",
        doubt.reason
    );
    assert_eq!(doubt.reason.to_wire(), WitnessRefusal::CommitUncertain);
    assert_eq!(doubt.operation, submission(&log.icp_frame));
    host.stop().await
}

/// How a scripted receipt store answers a placement.
#[derive(Clone)]
enum ScriptedPlacement {
    /// It cannot say whether the receipt was placed.
    Unresolved,
    /// It failed before placing anything.
    Unavailable,
    /// It answers that the position holds a receipt for this event.
    ClaimsAnotherEvent(EventSaid),
    /// It first makes this commit, then answers that the position holds the receipt of
    /// the event it committed.
    AfterCommitting(Box<RivalCommit>),
}

/// A commit another submission makes while this one's receipt is being placed.
#[derive(Clone)]
struct RivalCommit {
    gate: Gate,
    commit: CommitKelEvent,
}

/// How a scripted receipt store answers a supersession.
#[derive(Clone, Copy)]
enum ScriptedSupersession {
    /// As the real store behind it does.
    AsKept,
    /// It cannot say whether the receipt was replaced.
    Unresolved,
}

/// A receipt store that answers placements and supersessions as scripted.
#[derive(Clone)]
struct ScriptedReceipts {
    kept: InMemoryReceiptStore,
    placement: ScriptedPlacement,
    supersession: ScriptedSupersession,
}

/// What a scripted supersession runs with.
struct SupersessionRun {
    kept: <InMemoryReceiptStore as Service<SupersedeReceipt, StoreFault>>::Runner,
    scripted: ScriptedSupersession,
}

impl Service<PlaceReceipt, StoreFault> for ScriptedReceipts {
    type Runner = ScriptedPlacement;

    fn prepare(&mut self) -> Self::Runner {
        self.placement.clone()
    }

    async fn run(
        placement: Self::Runner,
        operation: PlaceReceipt,
    ) -> Outcome<PlaceReceipt, StoreFault> {
        let recorded = match placement {
            ScriptedPlacement::Unresolved => {
                return Outcome::Uncertain {
                    operation,
                    reason: StoreFault::new(ScriptedFailure),
                };
            }
            ScriptedPlacement::Unavailable => {
                return Outcome::Rejected {
                    operation,
                    reason: ReceiptPlacementRefusal::Unavailable(StoreFault::new(ScriptedFailure)),
                };
            }
            ScriptedPlacement::ClaimsAnotherEvent(recorded) => recorded,
            ScriptedPlacement::AfterCommitting(mut rival) => {
                match Gate::run(rival.gate.prepare(), rival.commit).await {
                    Outcome::Completed(proof) => proof.coordinate().event_said.clone(),
                    Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
                        return Outcome::Uncertain {
                            operation,
                            reason: StoreFault::new(ScriptedFailure),
                        };
                    }
                }
            }
        };
        Outcome::Rejected {
            operation,
            reason: ReceiptPlacementRefusal::OtherEventRecorded { recorded },
        }
    }
}

impl Service<SupersedeReceipt, StoreFault> for ScriptedReceipts {
    type Runner = SupersessionRun;

    fn prepare(&mut self) -> Self::Runner {
        SupersessionRun {
            kept: <InMemoryReceiptStore as Service<SupersedeReceipt, StoreFault>>::prepare(
                &mut self.kept,
            ),
            scripted: self.supersession,
        }
    }

    async fn run(
        run: Self::Runner,
        operation: SupersedeReceipt,
    ) -> Outcome<SupersedeReceipt, StoreFault> {
        match run.scripted {
            ScriptedSupersession::AsKept => {
                <InMemoryReceiptStore as Service<SupersedeReceipt, StoreFault>>::run(
                    run.kept, operation,
                )
                .await
            }
            ScriptedSupersession::Unresolved => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(ScriptedFailure),
            },
        }
    }
}

impl Hosting {
    /// The witness of seed 40, keeping receipts in a store that answers placements as
    /// `placement` scripts.
    fn witness_placing(
        &self,
        placement: ScriptedPlacement,
    ) -> Result<Pipeline<ScriptedReceipts>, Box<dyn Error>> {
        let real = self.witness(40)?;
        Ok(WitnessReceipting {
            gate: real.gate,
            signer: real.signer,
            receipts: ScriptedReceipts {
                kept: real.receipts,
                placement,
                supersession: ScriptedSupersession::AsKept,
            },
            escrow: real.escrow,
        })
    }
}

#[tokio::test]
async fn placement_the_store_cannot_resolve_leaves_the_committed_event_uncertain() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let host = hosting(roomy()?).await?;
    let mut pipeline = host.witness_placing(ScriptedPlacement::Unresolved)?;

    let doubt = unsure(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;

    assert!(
        matches!(doubt.reason, WitnessingUncertainty::Receipt(_)),
        "the placement is unresolved, and the witness answered {:?}",
        doubt.reason
    );
    assert_eq!(doubt.reason.to_wire(), WitnessRefusal::CommitUncertain);
    assert_eq!(doubt.operation, submission(&log.icp_frame));
    assert_eq!(host.log_of(&log.subject).await?.len(), 1);
    host.stop().await
}

#[tokio::test]
async fn placement_the_store_did_not_make_refuses_the_committed_event() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let host = hosting(roomy()?).await?;
    let mut pipeline = host.witness_placing(ScriptedPlacement::Unavailable)?;

    let refusal = refused(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;

    assert!(
        matches!(
            refusal.reason,
            WitnessingRefusal::Receipt(ReceiptPlacementRefusal::Unavailable(_))
        ),
        "the store placed nothing, and the witness answered {:?}",
        refusal.reason
    );
    assert_eq!(refusal.reason.to_wire(), WitnessRefusal::Unavailable);
    assert_eq!(refusal.operation, submission(&log.icp_frame));
    host.stop().await
}

#[tokio::test]
async fn receipt_of_another_event_the_store_no_longer_holds_is_not_replaced() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let host = hosting(roomy()?).await?;
    let claimed = ScriptedPlacement::ClaimsAnotherEvent(said_of(&log.ixn));
    let mut pipeline = host.witness_placing(claimed)?;

    let refusal = refused(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;

    assert!(
        matches!(
            refusal.reason,
            WitnessingRefusal::Supersession(ReceiptSupersessionRefusal::NothingRecorded)
        ),
        "the position holds no receipt to replace, and the witness answered {:?}",
        refusal.reason
    );
    assert_eq!(refusal.reason.to_wire(), WitnessRefusal::Unavailable);
    host.stop().await
}

#[tokio::test]
async fn receipt_already_replaced_for_the_event_is_the_one_it_is_answered_with() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let host = hosting(roomy()?).await?;
    let replaced_first = log.ixn_frame.clone();
    completed(
        &mut host.receipts.clone(),
        PlaceReceipt {
            coordinate: coordinate_of(&log.subject, 0, &log.icp),
            branch_generation: 0,
            observed_log_generation: 0,
            receipt: replaced_first.clone(),
        },
    )
    .await?;
    let claimed = ScriptedPlacement::ClaimsAnotherEvent(said_of(&log.ixn));
    let mut pipeline = host.witness_placing(claimed)?;

    let receipt = receipted(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;

    assert_eq!(receipt, replaced_first);
    host.stop().await
}

#[tokio::test]
async fn replacement_the_store_cannot_resolve_leaves_the_committed_event_uncertain() -> TestOutcome
{
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let host = hosting(roomy()?).await?;
    let claimed = ScriptedPlacement::ClaimsAnotherEvent(said_of(&log.ixn));
    let mut pipeline = host.witness_placing(claimed)?;
    pipeline.receipts.supersession = ScriptedSupersession::Unresolved;

    let doubt = unsure(settle(&mut pipeline, submission(&log.icp_frame)).await?)?;

    assert!(
        matches!(doubt.reason, WitnessingUncertainty::Receipt(_)),
        "the replacement is unresolved, and the witness answered {:?}",
        doubt.reason
    );
    assert_eq!(doubt.operation, submission(&log.icp_frame));
    host.stop().await
}

#[tokio::test]
async fn event_superseded_before_its_receipt_is_kept_replaces_no_receipt() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let recovery = recovery_of(&log, &witness)?;
    let host = hosting(roomy()?).await?;
    let mut real = host.witness(40)?;
    receipted(settle(&mut real, submission(&log.icp_frame)).await?)?;
    let recovers_first = ScriptedPlacement::AfterCommitting(Box::new(RivalCommit {
        gate: host.gate(40)?,
        commit: CommitKelEvent {
            subject: log.subject.clone(),
            frame: recovery.frame.clone(),
        },
    }));
    let mut pipeline = host.witness_placing(recovers_first)?;

    let refusal = refused(settle(&mut pipeline, submission(&log.ixn_frame)).await?)?;

    assert!(
        matches!(
            &refusal.reason,
            WitnessingRefusal::Commit(KelCommitRefusal::Rejected(KelRejection::Duplicity {
                sn,
                recorded
            })) if *sn == SequenceNo::new(1) && *recorded == said_of(&recovery.rot)
        ),
        "the recovery rotation took the position, and the witness answered {:?}",
        refusal.reason
    );
    assert_eq!(
        refusal.reason.to_wire(),
        WitnessRefusal::Duplicitous {
            recorded: said_of(&recovery.rot)
        }
    );
    assert_eq!(
        host.receipt_at(coordinate_of(&log.subject, 1, &log.ixn))
            .await?,
        ReceiptLookup::Absent
    );
    host.stop().await
}

/// An escrow that cannot say whether it parked an event.
#[derive(Clone)]
struct UnresolvedEscrow;

impl Service<ParkEvent, StoreFault> for UnresolvedEscrow {
    type Runner = ();

    fn prepare(&mut self) -> Self::Runner {}

    fn run(
        (): Self::Runner,
        operation: ParkEvent,
    ) -> impl Future<Output = Outcome<ParkEvent, StoreFault>> + Send + 'static {
        ready(Outcome::Uncertain {
            operation,
            reason: StoreFault::new(ScriptedFailure),
        })
    }
}

#[tokio::test]
async fn parking_the_escrow_cannot_resolve_leaves_the_held_event_uncertain() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let early_frame = signed_frame(&early_interaction(&log, 2)?, &controller_key(1)?, &[])?;
    let host = hosting(roomy()?).await?;
    let mut real = host.witness(40)?;
    receipted(settle(&mut real, submission(&log.icp_frame)).await?)?;
    let mut pipeline = WitnessReceipting {
        gate: real.gate,
        signer: real.signer,
        receipts: real.receipts,
        escrow: UnresolvedEscrow,
    };

    let doubt = unsure(settle(&mut pipeline, submission(&early_frame)).await?)?;

    assert!(
        matches!(doubt.reason, WitnessingUncertainty::Escrow(_)),
        "the parking is unresolved, and the witness answered {:?}",
        doubt.reason
    );
    assert_eq!(doubt.reason.to_wire(), WitnessRefusal::Unavailable);
    assert_eq!(doubt.operation, submission(&early_frame));
    host.stop().await
}
