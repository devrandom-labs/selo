//! The commit gate over key event logs hosted by a Bombay application: an event is proved
//! committed only once the hosted log holds it at its position.

mod kel_fixtures;

use std::convert::Infallible;
use std::error::Error;
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::OwnedItem;
use bombay::durable::{ConfiguredStore, Entities, EntityError, StoreConfig};
use bombay::entity::Refusal;
use bombay::{App, HostedAggregate, RunningApp};
use bytes::Bytes;
use cesr_stream::FrameRejectReason;
use kel_fixtures::{
    RotationSpec, WitnessKey, WitnessSet, committed_record, controller_key, delegated_inception,
    delegated_rotation, digest_seal, event_seal, inception, interaction, rotation, signed_frame,
    subject_of, witness_key,
};
use keri::{DelegationError, Rejection};
use keri_codec::{ParsedFrameError, SerializedEvent};
use mnesis_inmemory::InMemoryStore;
use mnesis_store::Store;
use selo_actors::{
    CommitKelEvent, CommittedKelProof, KelCborCodec, KelCommitGate, KelCommitRefusal,
    KelCommitUncertainty, KelEntity, KelEventLimit, KelProofRefusal, KelReadFault, KelReadHandle,
    KelRejection, ProveCommittedEvent, ReadKelLog, ReceiptCoordinate, WitnessAdmissionPolicy,
    WitnessCommitTerms,
};
use selo_bombay::EscrowCause;
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use selo_verify::VerifyError;
use tokio::sync::Barrier;
use tokio::time::timeout;

type TestOutcome = Result<(), Box<dyn Error>>;

type KelApp = RunningApp<
    (HostedAggregate<KelEntity, InMemoryStore, KelCborCodec>, ()),
    ConfiguredStore<InMemoryStore, KelCborCodec>,
>;

type KelLogs = Entities<KelEntity, InMemoryStore, KelCborCodec>;

type Gate = KelCommitGate<KelLogs>;

type Reader = KelReadHandle<KelLogs>;

type Settled = Outcome<CommitKelEvent, KelCommitUncertainty>;

type HostingStop = EntityError<InMemoryStore, KelEntity, KelCborCodec, Infallible>;

async fn within<Work: Future>(work: Work) -> Result<Work::Output, Box<dyn Error>> {
    Ok(timeout(Duration::from_secs(10), work).await?)
}

/// An application hosting key event logs on `store`, written as CBOR.
async fn started_on(store: &Store<InMemoryStore>) -> Result<KelApp, Box<dyn Error>> {
    let config = StoreConfig::new(store.clone()).codec(KelCborCodec::default());
    Ok(within(App::new().store(config).actor(KelEntity).start()).await??)
}

/// The gate `witness` commits through, over the logs `app` hosts, under `admission`.
fn gate_of(app: &KelApp, witness: &WitnessKey, admission: WitnessAdmissionPolicy) -> Gate {
    KelCommitGate::new(
        app.entities::<KelEntity, _>(),
        WitnessCommitTerms {
            witness: witness.aid.clone(),
            admission,
            event_limit: KelEventLimit::new(NonZeroU32::MAX),
        },
    )
}

fn designated(app: &KelApp, witness: &WitnessKey) -> Gate {
    gate_of(app, witness, WitnessAdmissionPolicy::DesignatedWitnessOnly)
}

fn commit_of(subject: &ControllerAid, frame: &CesrFrame) -> CommitKelEvent {
    CommitKelEvent {
        subject: subject.clone(),
        frame: frame.clone(),
    }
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
    within(Backend::run(backend.prepare(), operation)).await
}

/// Ask `gate` to commit `frame` to the log of `subject`.
async fn commit(
    gate: &mut Gate,
    subject: &ControllerAid,
    frame: &CesrFrame,
) -> Result<Settled, Box<dyn Error>> {
    settle(gate, commit_of(subject, frame)).await
}

fn coordinate_of(subject: &ControllerAid, sn: u128, event: &SerializedEvent) -> ReceiptCoordinate {
    ReceiptCoordinate {
        subject: subject.clone(),
        sn: SequenceNo::new(sn),
        event_said: said_of(event),
    }
}

/// What a proof says is committed.
#[derive(Debug, Eq, PartialEq)]
struct Proved {
    coordinate: ReceiptCoordinate,
    frame: CesrFrame,
    witness_index: Option<u32>,
}

impl Proved {
    fn by(proof: &CommittedKelProof) -> Self {
        Self {
            coordinate: proof.coordinate().clone(),
            frame: proof.frame().clone(),
            witness_index: proof.witness_index(),
        }
    }

    /// `event` of `subject`, committed at `sn` as `frame`, by the witness first in its set.
    fn first_witness(
        subject: &ControllerAid,
        event: &SerializedEvent,
        sn: u128,
        frame: &CesrFrame,
    ) -> Self {
        Self {
            coordinate: coordinate_of(subject, sn, event),
            frame: frame.clone(),
            witness_index: Some(0),
        }
    }
}

fn said_of(event: &SerializedEvent) -> EventSaid {
    EventSaid::new(event.said().clone())
}

/// A refused commit: the operation handed back, and why it was refused.
struct Refused {
    operation: CommitKelEvent,
    reason: KelCommitRefusal,
}

fn proved(settled: Settled) -> Result<CommittedKelProof, Box<dyn Error>> {
    match settled {
        Outcome::Completed(proof) => Ok(proof),
        Outcome::Rejected { reason, .. } => {
            Err(format!("the commit must be proved, and was refused: {reason:?}").into())
        }
        Outcome::Uncertain { reason, .. } => {
            Err(format!("the commit must be proved, and is uncertain: {reason:?}").into())
        }
    }
}

fn refused(settled: Settled) -> Result<Refused, Box<dyn Error>> {
    match settled {
        Outcome::Rejected { operation, reason } => Ok(Refused { operation, reason }),
        Outcome::Completed(proof) => {
            Err(format!("the commit must be refused, and was proved: {proof:?}").into())
        }
        Outcome::Uncertain { reason, .. } => {
            Err(format!("the commit must be refused, and is uncertain: {reason:?}").into())
        }
    }
}

/// Whether `reason` holds a delegated event until `delegator` commits its seal.
fn held_as_unanchored(
    reason: &KelCommitRefusal,
    expected: &DelegationError,
    delegator: &ControllerAid,
) -> bool {
    matches!(
        reason,
        KelCommitRefusal::AwaitingEvidence {
            cause: EscrowCause::UnanchoredDelegation,
            released_by,
            awaited: Rejection::Delegation(awaited),
        } if awaited == expected && released_by == delegator
    )
}

/// One identifier incepted with `witness` as its only witness, and its first interaction.
struct Incepted {
    subject: ControllerAid,
    icp: SerializedEvent,
    icp_frame: CesrFrame,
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
        ixn_frame: signed_frame(&ixn, &current, &[])?,
        subject,
        icp,
        ixn,
    })
}

#[tokio::test]
async fn gate_proves_the_event_it_committed() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);

    let inception_proof = proved(commit(&mut gate, &log.subject, &log.icp_frame).await?)?;
    let interaction_proof = proved(commit(&mut gate, &log.subject, &log.ixn_frame).await?)?;

    assert_eq!(
        Proved::by(&inception_proof),
        Proved::first_witness(&log.subject, &log.icp, 0, &log.icp_frame)
    );
    assert_eq!(
        Proved::by(&interaction_proof),
        Proved::first_witness(&log.subject, &log.ixn, 1, &log.ixn_frame)
    );
    let hosted = within(app.entity::<KelEntity, _>(log.subject.clone()).state()).await??;
    assert_eq!(
        hosted.records(),
        [
            committed_record(&log.icp, 0, &log.icp_frame),
            committed_record(&log.ixn, 1, &log.ixn_frame)
        ]
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn resubmitted_event_is_proved_as_it_was_first_committed() -> TestOutcome {
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let (witness, second_witness) = (witness_key(40)?, witness_key(41)?);
    let icp = inception(
        &current,
        &next,
        WitnessSet::of(&[&witness, &second_witness], 2),
    )?;
    let subject = subject_of(&icp);
    let first_seen = signed_frame(&icp, &current, &[])?;
    let receipted = signed_frame(&icp, &current, &[second_witness.receipt(&icp, 1)?])?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);
    proved(commit(&mut gate, &subject, &first_seen).await?)?;

    let again = proved(commit(&mut gate, &subject, &receipted).await?)?;

    assert_eq!(
        Proved::by(&again),
        Proved::first_witness(&subject, &icp, 0, &first_seen)
    );
    let hosted = within(app.entity::<KelEntity, _>(subject.clone()).state()).await??;
    assert_eq!(hosted.records(), [committed_record(&icp, 0, &first_seen)]);
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn refused_event_is_handed_back_and_nothing_is_committed() -> TestOutcome {
    let (current, next, stranger) = (controller_key(1)?, controller_key(2)?, controller_key(9)?);
    let witness = witness_key(40)?;
    let icp = inception(&current, &next, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let forged = signed_frame(&icp, &stranger, &[])?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);

    let refusal = refused(commit(&mut gate, &subject, &forged).await?)?;

    assert_eq!(refusal.operation, commit_of(&subject, &forged));
    assert!(
        matches!(
            refusal.reason,
            KelCommitRefusal::Rejected(KelRejection::Refused(Rejection::MissingSignatures {
                verified: 0
            }))
        ),
        "nobody entitled signed the inception, and the gate answered {:?}",
        refusal.reason
    );
    let hosted = within(app.entity::<KelEntity, _>(subject.clone()).state()).await??;
    assert!(hosted.is_empty());
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn bytes_that_are_not_a_key_event_are_refused_as_a_frame_fault() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let noise = CesrFrame::new(Bytes::from_static(b"not a key event"))?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);

    let refusal = refused(commit(&mut gate, &log.subject, &noise).await?)?;

    assert!(
        matches!(
            &refusal.reason,
            KelCommitRefusal::Rejected(KelRejection::Frame(VerifyError::Frame(fault)))
                if matches!(
                    **fault,
                    ParsedFrameError::Scan(FrameRejectReason::InvalidColdStart { byte: b'n' })
                )
        ),
        "the first byte opens no frame, and the gate answered {:?}",
        refusal.reason
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn event_of_another_identifier_is_refused_before_any_log_decides() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let (other_current, other_next) = (controller_key(5)?, controller_key(6)?);
    let other_icp = inception(&other_current, &other_next, WitnessSet::of(&[&witness], 1))?;
    let other = subject_of(&other_icp);
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);

    let refusal = refused(commit(&mut gate, &other, &log.icp_frame).await?)?;

    assert!(
        matches!(
            &refusal.reason,
            KelCommitRefusal::Rejected(KelRejection::OtherSubject { named }) if *named == log.subject
        ),
        "the event names another identifier, and the gate answered {:?}",
        refusal.reason
    );
    let hosted = within(app.entity::<KelEntity, _>(other.clone()).state()).await??;
    assert!(hosted.is_empty());
    within(app.shutdown()).await??;
    Ok(())
}

/// A delegator and the identifier it delegates, both witnessed by one witness.
struct Delegation {
    delegator: ControllerAid,
    delegator_icp: SerializedEvent,
    delegator_icp_frame: CesrFrame,
    delegate: ControllerAid,
    dip: SerializedEvent,
    dip_frame: CesrFrame,
}

impl Delegation {
    /// The delegator's interaction at `sn` after `prior`, sealing `delegated` at `delegated_sn`.
    fn sealing(
        &self,
        prior: &SerializedEvent,
        sn: u128,
        delegated: &SerializedEvent,
        delegated_sn: u128,
    ) -> Result<CesrFrame, Box<dyn Error>> {
        let seal = event_seal(delegated, &self.delegate, delegated_sn);
        let sealing = interaction(prior, &self.delegator, sn, vec![seal])?;
        signed_frame(&sealing, &controller_key(20)?, &[])
    }
}

fn delegation(witness: &WitnessKey) -> Result<Delegation, Box<dyn Error>> {
    let (delegator_key, delegator_next) = (controller_key(20)?, controller_key(21)?);
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let witnesses = WitnessSet::of(&[witness], 1);
    let delegator_icp = inception(&delegator_key, &delegator_next, witnesses.clone())?;
    let delegator = subject_of(&delegator_icp);
    let dip = delegated_inception(&delegator, &current, &next, witnesses)?;
    Ok(Delegation {
        delegator_icp_frame: signed_frame(&delegator_icp, &delegator_key, &[])?,
        delegate: subject_of(&dip),
        dip_frame: signed_frame(&dip, &current, &[])?,
        delegator,
        delegator_icp,
        dip,
    })
}

#[tokio::test]
async fn delegated_inception_is_committed_on_the_seal_in_the_delegators_hosted_log() -> TestOutcome
{
    let witness = witness_key(40)?;
    let held = delegation(&witness)?;
    let sealing = held.sealing(&held.delegator_icp, 1, &held.dip, 0)?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);
    proved(commit(&mut gate, &held.delegator, &held.delegator_icp_frame).await?)?;
    proved(commit(&mut gate, &held.delegator, &sealing).await?)?;

    let proof = proved(commit(&mut gate, &held.delegate, &held.dip_frame).await?)?;

    assert_eq!(
        Proved::by(&proof),
        Proved::first_witness(&held.delegate, &held.dip, 0, &held.dip_frame)
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn event_past_the_next_sequence_number_waits_on_its_own_identifiers_next_commit()
-> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let early = interaction(&log.ixn, &log.subject, 2, vec![])?;
    let early_frame = signed_frame(&early, &controller_key(1)?, &[])?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);
    proved(commit(&mut gate, &log.subject, &log.icp_frame).await?)?;

    let refusal = refused(commit(&mut gate, &log.subject, &early_frame).await?)?;

    assert!(
        matches!(
            &refusal.reason,
            KelCommitRefusal::AwaitingEvidence {
                cause: EscrowCause::OutOfOrder,
                released_by,
                awaited: Rejection::OutOfOrder {
                    expected: 1,
                    actual: 2
                },
            } if *released_by == log.subject
        ),
        "sequence number 2 cannot follow 0, and the gate answered {:?}",
        refusal.reason
    );
    assert_eq!(refusal.operation.frame, early_frame);
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn delegated_inception_waits_while_the_witness_holds_nothing_of_its_delegator() -> TestOutcome
{
    let witness = witness_key(40)?;
    let held = delegation(&witness)?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);

    let refusal = refused(commit(&mut gate, &held.delegate, &held.dip_frame).await?)?;

    assert!(
        held_as_unanchored(
            &refusal.reason,
            &DelegationError::EvidenceRequired,
            &held.delegator
        ),
        "the witness holds no log of the delegator, and the gate answered {:?}",
        refusal.reason
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn delegated_inception_waits_while_the_delegators_hosted_log_holds_no_seal() -> TestOutcome {
    let witness = witness_key(40)?;
    let held = delegation(&witness)?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);
    proved(commit(&mut gate, &held.delegator, &held.delegator_icp_frame).await?)?;

    let refusal = refused(commit(&mut gate, &held.delegate, &held.dip_frame).await?)?;

    assert!(
        held_as_unanchored(
            &refusal.reason,
            &DelegationError::SealNotFound,
            &held.delegator
        ),
        "the delegator has sealed nothing, and the gate answered {:?}",
        refusal.reason
    );
    let hosted = within(app.entity::<KelEntity, _>(held.delegate.clone()).state()).await??;
    assert!(hosted.is_empty());
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn delegated_identifiers_event_past_the_next_sequence_number_waits_on_its_own_commit()
-> TestOutcome {
    let witness = witness_key(40)?;
    let held = delegation(&witness)?;
    let sealing = held.sealing(&held.delegator_icp, 1, &held.dip, 0)?;
    let skipped = interaction(&held.dip, &held.delegate, 1, vec![])?;
    let early = interaction(&skipped, &held.delegate, 2, vec![])?;
    let early_frame = signed_frame(&early, &controller_key(1)?, &[])?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);
    proved(commit(&mut gate, &held.delegator, &held.delegator_icp_frame).await?)?;
    proved(commit(&mut gate, &held.delegator, &sealing).await?)?;
    proved(commit(&mut gate, &held.delegate, &held.dip_frame).await?)?;

    let refusal = refused(commit(&mut gate, &held.delegate, &early_frame).await?)?;

    assert!(
        matches!(
            &refusal.reason,
            KelCommitRefusal::AwaitingEvidence {
                cause: EscrowCause::OutOfOrder,
                released_by,
                awaited: Rejection::OutOfOrder {
                    expected: 1,
                    actual: 2
                },
            } if *released_by == held.delegate
        ),
        "the delegate's own next event releases it, and the gate answered {:?}",
        refusal.reason
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn delegated_rotation_is_committed_on_the_delegator_its_committed_log_names() -> TestOutcome {
    let witness = witness_key(40)?;
    let held = delegation(&witness)?;
    let (revealed, next) = (controller_key(2)?, controller_key(3)?);
    let drt = delegated_rotation(RotationSpec {
        subject: &held.delegate,
        prior: held.dip.said(),
        sn: 1,
        revealed: &revealed,
        next: &next,
        prior_witnesses: vec![witness.prefix()],
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    let drt_frame = signed_frame(&drt, &revealed, &[])?;
    let delegator_key = controller_key(20)?;
    let seals_inception = interaction(
        &held.delegator_icp,
        &held.delegator,
        1,
        vec![event_seal(&held.dip, &held.delegate, 0)],
    )?;
    let seals_rotation = interaction(
        &seals_inception,
        &held.delegator,
        2,
        vec![event_seal(&drt, &held.delegate, 1)],
    )?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);
    proved(commit(&mut gate, &held.delegator, &held.delegator_icp_frame).await?)?;
    let first_seal = signed_frame(&seals_inception, &delegator_key, &[])?;
    proved(commit(&mut gate, &held.delegator, &first_seal).await?)?;
    proved(commit(&mut gate, &held.delegate, &held.dip_frame).await?)?;
    let unsealed = refused(commit(&mut gate, &held.delegate, &drt_frame).await?)?;
    let second_seal = signed_frame(&seals_rotation, &delegator_key, &[])?;
    proved(commit(&mut gate, &held.delegator, &second_seal).await?)?;

    let proof = proved(commit(&mut gate, &held.delegate, &drt_frame).await?)?;

    assert!(
        held_as_unanchored(
            &unsealed.reason,
            &DelegationError::SealNotFound,
            &held.delegator
        ),
        "the delegator had not yet sealed the rotation, and the gate answered {:?}",
        unsealed.reason
    );
    assert_eq!(
        Proved::by(&proof),
        Proved::first_witness(&held.delegate, &drt, 1, &drt_frame)
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn recovery_rotation_is_proved_and_the_interaction_it_superseded_no_longer_is() -> TestOutcome
{
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let (revealed, next) = (controller_key(2)?, controller_key(3)?);
    let recovery = rotation(RotationSpec {
        subject: &log.subject,
        prior: log.icp.said(),
        sn: 1,
        revealed: &revealed,
        next: &next,
        prior_witnesses: vec![witness.prefix()],
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    let recovery_frame = signed_frame(&recovery, &revealed, &[])?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);
    proved(commit(&mut gate, &log.subject, &log.icp_frame).await?)?;
    proved(commit(&mut gate, &log.subject, &log.ixn_frame).await?)?;

    let proof = proved(commit(&mut gate, &log.subject, &recovery_frame).await?)?;
    let superseded = refused(commit(&mut gate, &log.subject, &log.ixn_frame).await?)?;

    assert_eq!(
        Proved::by(&proof),
        Proved::first_witness(&log.subject, &recovery, 1, &recovery_frame)
    );
    assert!(
        matches!(
            &superseded.reason,
            KelCommitRefusal::Rejected(KelRejection::Duplicity { sn, recorded })
                if *sn == SequenceNo::new(1) && *recorded == said_of(&recovery)
        ),
        "the recovery rotation holds the position, and the gate answered {:?}",
        superseded.reason
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn proof_carries_the_place_of_the_witness_in_the_set_governing_the_event() -> TestOutcome {
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let (first, second, outsider) = (witness_key(40)?, witness_key(41)?, witness_key(42)?);
    let icp = inception(&current, &next, WitnessSet::of(&[&first, &second], 2))?;
    let subject = subject_of(&icp);
    let receipted = signed_frame(
        &icp,
        &current,
        &[first.receipt(&icp, 0)?, second.receipt(&icp, 1)?],
    )?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let outsider_app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut second_gate = designated(&app, &second);
    let mut outsider_gate = gate_of(
        &outsider_app,
        &outsider,
        WitnessAdmissionPolicy::AcceptAnyValidEvent,
    );

    let named = proved(commit(&mut second_gate, &subject, &receipted).await?)?;
    let unnamed = proved(commit(&mut outsider_gate, &subject, &receipted).await?)?;

    assert_eq!(named.witness_index(), Some(1));
    assert_eq!(unnamed.witness_index(), None);
    within(app.shutdown()).await??;
    within(outsider_app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn witness_committing_only_events_that_name_it_refuses_one_that_does_not() -> TestOutcome {
    let (named, outsider) = (witness_key(40)?, witness_key(42)?);
    let log = incepted(&named)?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &outsider);

    let refusal = refused(commit(&mut gate, &log.subject, &log.icp_frame).await?)?;

    assert!(
        matches!(
            refusal.reason,
            KelCommitRefusal::Rejected(KelRejection::NotDesignated)
        ),
        "the inception names another witness, and the gate answered {:?}",
        refusal.reason
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn witness_keeping_one_event_per_identifier_refuses_the_second() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let one_event = KelEventLimit::new(NonZeroU32::MIN);
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = KelCommitGate::new(
        app.entities::<KelEntity, _>(),
        WitnessCommitTerms {
            witness: witness.aid.clone(),
            admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
            event_limit: one_event,
        },
    );
    proved(commit(&mut gate, &log.subject, &log.icp_frame).await?)?;

    let refusal = refused(commit(&mut gate, &log.subject, &log.ixn_frame).await?)?;

    assert!(
        matches!(
            refusal.reason,
            KelCommitRefusal::Rejected(KelRejection::EventLimitReached { limit }) if limit == one_event
        ),
        "the log is full, and the gate answered {:?}",
        refusal.reason
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gates_racing_for_one_position_prove_exactly_the_event_the_log_holds() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let current = controller_key(1)?;
    let rival = interaction(&log.icp, &log.subject, 1, vec![digest_seal(b"rival")?])?;
    let rival_frame = signed_frame(&rival, &current, &[])?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);
    proved(commit(&mut gate, &log.subject, &log.icp_frame).await?)?;
    let start = Arc::new(Barrier::new(2));

    let racing = [&log.ixn_frame, &rival_frame].map(|frame| {
        let start = Arc::clone(&start);
        let runner = gate.prepare();
        let operation = commit_of(&log.subject, frame);
        tokio::spawn(async move {
            start.wait().await;
            match Gate::run(runner, operation).await {
                Outcome::Completed(proof) => Ok(proof.coordinate().event_said.clone()),
                Outcome::Rejected { reason, .. } => Err(match reason {
                    KelCommitRefusal::Rejected(KelRejection::Duplicity { sn, recorded })
                        if sn == SequenceNo::new(1) =>
                    {
                        format!("lost to {recorded}")
                    }
                    KelCommitRefusal::Busy => "busy".to_owned(),
                    other => format!("{other:?}"),
                }),
                Outcome::Uncertain { reason, .. } => Err(format!("uncertain: {reason:?}")),
            }
        })
    });
    let [one, other] = racing;
    let outcomes = [within(one).await??, within(other).await??];

    let hosted = within(app.entity::<KelEntity, _>(log.subject.clone()).state()).await??;
    let winner = hosted
        .record_at(SequenceNo::new(1))
        .ok_or("neither racing event was committed")?
        .event_said
        .clone();
    assert_eq!(hosted.len(), 2);
    let proofs: Vec<&EventSaid> = outcomes.iter().flatten().collect();
    assert_eq!(
        proofs,
        [&winner],
        "exactly the committed event is proved, and the gates answered {outcomes:?}"
    );
    let lost = format!("lost to {winner}");
    assert!(
        outcomes
            .iter()
            .filter_map(|outcome| outcome.as_ref().err())
            .all(|loser| *loser == lost || loser == "busy"),
        "the loser is told of the winner or that the log was busy, and the gates answered \
         {outcomes:?}"
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn reopened_application_proves_what_the_closed_one_committed() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let store = Store::new(InMemoryStore::new());
    let app = started_on(&store).await?;
    let mut gate = designated(&app, &witness);
    proved(commit(&mut gate, &log.subject, &log.icp_frame).await?)?;
    within(app.shutdown()).await??;

    let reopened = started_on(&store).await?;
    let mut reopened_gate = designated(&reopened, &witness);
    let again = proved(commit(&mut reopened_gate, &log.subject, &log.icp_frame).await?)?;
    let next = proved(commit(&mut reopened_gate, &log.subject, &log.ixn_frame).await?)?;

    assert_eq!(
        Proved::by(&again),
        Proved::first_witness(&log.subject, &log.icp, 0, &log.icp_frame)
    );
    assert_eq!(
        Proved::by(&next),
        Proved::first_witness(&log.subject, &log.ixn, 1, &log.ixn_frame)
    );
    within(reopened.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn gate_over_a_stopped_application_refuses_and_hands_the_event_back() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);
    within(app.shutdown()).await??;

    let refusal = refused(commit(&mut gate, &log.subject, &log.icp_frame).await?)?;

    assert_eq!(refusal.operation, commit_of(&log.subject, &log.icp_frame));
    let KelCommitRefusal::Unavailable(fault) = &refusal.reason else {
        return Err(format!(
            "no log is hosted any more, and the gate answered {:?}",
            refusal.reason
        )
        .into());
    };
    let stop = fault
        .source()
        .and_then(|cause| cause.downcast_ref::<HostingStop>());
    assert!(
        matches!(stop, Some(EntityError::Refused(Refusal::Shutdown))),
        "the stopped application admits no call, and the hosting answered {stop:?}"
    );
    Ok(())
}

fn reader_of(app: &KelApp, witness: &WitnessKey) -> Reader {
    KelReadHandle::new(app.entities::<KelEntity, _>(), witness.aid.clone())
}

fn prove_of(subject: &ControllerAid, sn: u128, event: &SerializedEvent) -> ProveCommittedEvent {
    ProveCommittedEvent {
        coordinate: coordinate_of(subject, sn, event),
    }
}

/// Ask `reader` to prove the event `asked` names.
async fn prove(
    reader: &mut Reader,
    asked: ProveCommittedEvent,
) -> Result<Result<CommittedKelProof, KelProofRefusal>, Box<dyn Error>> {
    let settled: Outcome<ProveCommittedEvent, Infallible> = settle(reader, asked).await?;
    Ok(match settled {
        Outcome::Completed(proof) => Ok(proof),
        Outcome::Rejected { reason, .. } => Err(reason),
        Outcome::Uncertain { reason, .. } => match reason {},
    })
}

#[tokio::test]
async fn reader_answers_the_committed_log_of_an_identifier() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);
    proved(commit(&mut gate, &log.subject, &log.icp_frame).await?)?;
    let mut reader = gate.reader();

    let asked = ReadKelLog {
        subject: log.subject.clone(),
    };
    let settled: Outcome<ReadKelLog, Infallible> = settle(&mut reader, asked).await?;

    let read = match settled {
        Outcome::Completed(read) => read,
        Outcome::Rejected { reason, .. } => {
            return Err(format!("the log must be read, and the reader answered {reason:?}").into());
        }
        Outcome::Uncertain { reason, .. } => match reason {},
    };
    assert_eq!(
        read.records(),
        [committed_record(&log.icp, 0, &log.icp_frame)]
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn reader_proves_an_event_the_hosted_log_holds() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);
    proved(commit(&mut gate, &log.subject, &log.icp_frame).await?)?;
    proved(commit(&mut gate, &log.subject, &log.ixn_frame).await?)?;
    let mut reader = reader_of(&app, &witness);

    let proof = prove(&mut reader, prove_of(&log.subject, 1, &log.ixn)).await??;

    assert_eq!(
        Proved::by(&proof),
        Proved::first_witness(&log.subject, &log.ixn, 1, &log.ixn_frame)
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn reader_proves_nothing_the_hosted_log_does_not_hold() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut gate = designated(&app, &witness);
    proved(commit(&mut gate, &log.subject, &log.icp_frame).await?)?;
    let mut reader = reader_of(&app, &witness);

    let ahead = prove(&mut reader, prove_of(&log.subject, 1, &log.ixn)).await?;
    let elsewhere = prove(&mut reader, prove_of(&log.subject, 0, &log.ixn)).await?;

    assert!(
        matches!(
            &ahead,
            Err(KelProofRefusal::NotCommitted { recorded: None })
        ),
        "the log ends before the position, and the reader answered {ahead:?}"
    );
    assert!(
        matches!(
            &elsewhere,
            Err(KelProofRefusal::NotCommitted { recorded: Some(recorded) })
                if *recorded == said_of(&log.icp)
        ),
        "the position holds the inception, and the reader answered {elsewhere:?}"
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn reader_over_a_stopped_application_reports_the_log_unavailable() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let mut reader = reader_of(&app, &witness);
    within(app.shutdown()).await??;

    let asked = ReadKelLog {
        subject: log.subject.clone(),
    };
    let settled: Outcome<ReadKelLog, Infallible> = settle(&mut reader, asked).await?;

    let Outcome::Rejected { operation, reason } = settled else {
        return Err("no log is hosted any more, and the reader settled otherwise".into());
    };
    assert_eq!(operation.subject, log.subject);
    let KelReadFault::Unavailable(fault) = &reason else {
        return Err(
            format!("no log is hosted any more, and the reader answered {reason:?}").into(),
        );
    };
    let stop = fault
        .source()
        .and_then(|cause| cause.downcast_ref::<HostingStop>());
    assert!(
        matches!(stop, Some(EntityError::Refused(Refusal::Shutdown))),
        "the stopped application admits no call, and the hosting answered {stop:?}"
    );
    Ok(())
}
