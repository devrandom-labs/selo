//! The key event log aggregate hosted by a Bombay application on an event store: its
//! decisions reach the store as CBOR, and a log outlives the application that wrote it.

mod kel_fixtures;

use std::error::Error;
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use bombay::durable::{ConfiguredStore, Decision, EntityError, StoreConfig};
use bombay::{App, HostedAggregate, RunningApp};
use kel_fixtures::{
    RotationSpec, WitnessKey, WitnessSet, committed_record, controller_key, delegated_inception,
    digest_seal, event_seal, inception, interaction, pre_verified, rotation, signed_frame,
    subject_of, witness_key,
};
use keri::Rejection;
use mnesis_inmemory::InMemoryStore;
use mnesis_store::Store;
use selo_actors::{
    DelegationAnchor, KelAggregateState, KelCborCodec, KelEntity, KelEventLimit, KelLogHealth,
    KelRejection, SubmitKelEvent, WitnessAdmissionPolicy,
};
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use tokio::sync::Barrier;
use tokio::time::timeout;

type TestOutcome = Result<(), Box<dyn Error>>;

type KelApp = RunningApp<
    (HostedAggregate<KelEntity, InMemoryStore, KelCborCodec>, ()),
    ConfiguredStore<InMemoryStore, KelCborCodec>,
>;

type KelDecision = Decision<KelAggregateState, KelRejection>;

async fn within<Work: Future>(work: Work) -> Result<Work::Output, Box<dyn Error>> {
    Ok(timeout(Duration::from_secs(10), work).await?)
}

/// An application hosting key event logs on `store`, written as CBOR.
async fn started_on(store: &Store<InMemoryStore>) -> Result<KelApp, Box<dyn Error>> {
    let config = StoreConfig::new(store.clone()).codec(KelCborCodec::default());
    Ok(within(App::new().store(config).actor(KelEntity).start()).await??)
}

fn submission(
    subject: &ControllerAid,
    witness: &WitnessKey,
    frame: &CesrFrame,
    delegation_anchor: Option<DelegationAnchor>,
) -> SubmitKelEvent {
    SubmitKelEvent {
        subject: subject.clone(),
        frame: frame.clone(),
        witness: witness.aid.clone(),
        admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
        event_limit: KelEventLimit::new(NonZeroU32::MAX),
        delegation_anchor,
    }
}

/// Submit `frame` to the log of `subject` hosted by `app`.
async fn submit(
    app: &KelApp,
    subject: &ControllerAid,
    witness: &WitnessKey,
    frame: &CesrFrame,
) -> Result<KelDecision, Box<dyn Error>> {
    let log = app.entity::<KelEntity, _>(subject.clone());
    Ok(within(log.handle(submission(subject, witness, frame, None))).await??)
}

async fn log_of(
    app: &KelApp,
    subject: &ControllerAid,
) -> Result<KelAggregateState, Box<dyn Error>> {
    Ok(within(app.entity::<KelEntity, _>(subject.clone()).state()).await??)
}

#[tokio::test]
async fn hosted_log_commits_an_event_and_answers_its_resubmission_without_writing() -> TestOutcome {
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let witness = witness_key(40)?;
    let icp = inception(&current, &next, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let frame = signed_frame(&icp, &current, &[])?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;

    let first = submit(&app, &subject, &witness, &frame).await?;
    let again = submit(&app, &subject, &witness, &frame).await?;

    let committed = [committed_record(&icp, 0, &frame)];
    assert!(
        matches!(&first, Decision::Changed(log) if log.records() == committed),
        "the inception extends an empty log, and the log answered {first:?}"
    );
    assert!(
        matches!(&again, Decision::NoOp(log) if log.records() == committed),
        "the inception is already committed, and the log answered {again:?}"
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn hosted_log_reports_a_refusal_and_writes_nothing() -> TestOutcome {
    let (current, next, stranger) = (controller_key(1)?, controller_key(2)?, controller_key(9)?);
    let witness = witness_key(40)?;
    let icp = inception(&current, &next, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let app = started_on(&Store::new(InMemoryStore::new())).await?;

    let refused = submit(
        &app,
        &subject,
        &witness,
        &signed_frame(&icp, &stranger, &[])?,
    )
    .await?;

    assert!(
        matches!(
            refused,
            Decision::Rejected(KelRejection::Refused(Rejection::MissingSignatures {
                verified: 0
            }))
        ),
        "nobody entitled signed the inception, and the log answered {refused:?}"
    );
    assert!(log_of(&app, &subject).await?.is_empty());
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn log_is_read_back_by_the_application_that_reopens_its_store() -> TestOutcome {
    let (first, second, third) = (controller_key(1)?, controller_key(2)?, controller_key(3)?);
    let witness = witness_key(40)?;
    let witnesses = WitnessSet::of(&[&witness], 1);
    let icp = inception(&first, &second, witnesses.clone())?;
    let subject = subject_of(&icp);
    let ixn = interaction(
        &icp,
        &subject,
        1,
        vec![digest_seal(b"before the rotation")?],
    )?;
    let rot = rotation(RotationSpec {
        subject: &subject,
        prior: ixn.said(),
        sn: 2,
        revealed: &second,
        next: &third,
        prior_witnesses: witnesses.witnesses,
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    let store = Store::new(InMemoryStore::new());
    let app = started_on(&store).await?;
    submit(&app, &subject, &witness, &signed_frame(&icp, &first, &[])?).await?;
    submit(&app, &subject, &witness, &signed_frame(&ixn, &first, &[])?).await?;
    submit(&app, &subject, &witness, &signed_frame(&rot, &second, &[])?).await?;
    let written = log_of(&app, &subject).await?;
    within(app.shutdown()).await??;

    let reopened = started_on(&store).await?;
    let read = log_of(&reopened, &subject).await?;

    assert_eq!(read.len(), 3);
    assert_eq!(read.health(), KelLogHealth::Sound);
    assert_eq!(read.records(), written.records());
    assert_eq!(read.key_state(), written.key_state());
    within(reopened.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn delegated_inception_commits_on_the_seal_read_from_the_delegators_hosted_log() -> TestOutcome
{
    let (delegator_key, delegator_next) = (controller_key(20)?, controller_key(21)?);
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let witness = witness_key(40)?;
    let witnesses = WitnessSet::of(&[&witness], 1);
    let delegator_icp = inception(&delegator_key, &delegator_next, witnesses.clone())?;
    let delegator = subject_of(&delegator_icp);
    let dip = delegated_inception(&delegator, &current, &next, witnesses)?;
    let delegate = subject_of(&dip);
    let dip_frame = signed_frame(&dip, &current, &[])?;
    let sealing = interaction(
        &delegator_icp,
        &delegator,
        1,
        vec![event_seal(&dip, &delegate, 0)],
    )?;
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    let icp_frame = signed_frame(&delegator_icp, &delegator_key, &[])?;
    submit(&app, &delegator, &witness, &icp_frame).await?;
    submit(
        &app,
        &delegator,
        &witness,
        &signed_frame(&sealing, &delegator_key, &[])?,
    )
    .await?;

    let anchor = log_of(&app, &delegator)
        .await?
        .anchor_for(&pre_verified(&dip_frame, None)?)?;
    let delegate_log = app.entity::<KelEntity, _>(delegate.clone());
    let decided =
        within(delegate_log.handle(submission(&delegate, &witness, &dip_frame, anchor))).await??;

    assert!(
        matches!(
            &decided,
            Decision::Changed(log) if log.records() == [committed_record(&dip, 0, &dip_frame)]
        ),
        "the delegator's committed log seals the inception, and the log answered {decided:?}"
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_signed_events_racing_for_one_position_commit_exactly_one() -> TestOutcome {
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let witness = witness_key(40)?;
    let icp = inception(&current, &next, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let rivals = [
        interaction(&icp, &subject, 1, vec![digest_seal(b"one")?])?,
        interaction(&icp, &subject, 1, vec![digest_seal(b"other")?])?,
    ];
    let rival_saids = [
        EventSaid::new(rivals[0].said().clone()),
        EventSaid::new(rivals[1].said().clone()),
    ];
    let app = started_on(&Store::new(InMemoryStore::new())).await?;
    submit(
        &app,
        &subject,
        &witness,
        &signed_frame(&icp, &current, &[])?,
    )
    .await?;
    let commands = [
        submission(
            &subject,
            &witness,
            &signed_frame(&rivals[0], &current, &[])?,
            None,
        ),
        submission(
            &subject,
            &witness,
            &signed_frame(&rivals[1], &current, &[])?,
            None,
        ),
    ];
    let start = Arc::new(Barrier::new(2));

    let racing = commands.map(|command| {
        let start = Arc::clone(&start);
        let log = app.entity::<KelEntity, _>(subject.clone());
        tokio::spawn(async move {
            start.wait().await;
            log.handle(command).await.map_err(|fault| match fault {
                EntityError::Busy => "busy".to_owned(),
                other => format!("{other:?}"),
            })
        })
    });
    let [one, other] = racing;
    let outcomes = [within(one).await??, within(other).await??];

    let committed = log_of(&app, &subject).await?;
    let winner = committed
        .record_at(SequenceNo::new(1))
        .ok_or("neither racing event was committed")?
        .event_said
        .clone();
    assert_eq!(committed.len(), 2);
    assert!(rival_saids.contains(&winner));
    let wins = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, Ok(Decision::Changed(_))))
        .count();
    assert_eq!(wins, 1, "the racing events were answered {outcomes:?}");
    assert!(
        outcomes.iter().all(|outcome| match outcome {
            Ok(Decision::Changed(log)) => log.len() == 2,
            Ok(Decision::Rejected(KelRejection::Duplicity { sn, recorded })) =>
                *sn == SequenceNo::new(1) && *recorded == winner,
            Err(busy) => busy == "busy",
            Ok(Decision::NoOp(_) | Decision::Rejected(_)) => false,
        }),
        "the loser is told of the winner or that the log was busy, and they were answered \
         {outcomes:?}"
    );
    within(app.shutdown()).await??;
    Ok(())
}
