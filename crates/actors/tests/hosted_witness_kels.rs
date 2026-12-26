//! Crate-local verification of [`HostedWitnessKels`] over real hosted `KelEntity` logs and
//! `InMemoryReceiptStore`: absent identifiers, root and bounded delegation chains
//! (`MAX_DELEGATION_DEPTH = 4`, depth-4 accepted vs depth-5 rejected), and multi-page receipt
//! pagination across `KEL_PAGE_LIMIT = 64` (`129` witnessed events across 3 receipt pages).

mod kel_fixtures;

use std::error::Error;
use std::num::NonZeroU32;
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::OwnedItem;
use bombay::durable::StoreConfig;
use bombay::prelude::*;
use kel_fixtures::{
    WitnessKey, WitnessSet, controller_key, delegated_inception, digest_seal, event_seal,
    inception, interaction, signed_frame, subject_of, witness_key, witness_pair,
};
use keri_codec::SerializedEvent;
use mnesis_inmemory::InMemoryStore;
use mnesis_store::Store;
use selo_actors::{
    EscrowLimits, HostedWitnessKels, InMemoryEscrowStore, InMemoryEscrowTable,
    InMemoryReceiptStore, InMemoryReceiptTable, KelCborCodec, KelCommitGate, KelEntity,
    KelEventLimit, KelReadHandle, ResolveIssuerVerifiedKel, ResolveSenderVerifiedKel,
    SoftwareWitnessSigner, StoreInstant, WitnessAdmissionPolicy, WitnessCommitTerms,
    WitnessKelEvent, WitnessReceipting, WitnessTicket,
};
use selo_bombay::WitnessAck;
use selo_core::{CesrFrame, ControllerAid};
use selo_store_conformance::controller;

type TestOutcome = Result<(), Box<dyn Error>>;

const PAGE_LIMIT: u16 = 128;
const RECEIVED: StoreInstant = StoreInstant::from_unix_millis(1_700_000_000_000);

async fn settle<Backend, Operation, Uncertainty>(
    backend: &mut Backend,
    operation: Operation,
) -> Outcome<Operation, Uncertainty>
where
    Backend: Service<Operation, Uncertainty>,
    Operation: OwnedItem,
{
    Box::pin(Backend::run(backend.prepare(), operation)).await
}

async fn witness_event<Gate>(
    pipeline: &mut WitnessReceipting<
        Gate,
        SoftwareWitnessSigner,
        InMemoryReceiptStore,
        InMemoryEscrowStore,
    >,
    ticket: u64,
    frame: &CesrFrame,
) -> TestOutcome
where
    WitnessReceipting<Gate, SoftwareWitnessSigner, InMemoryReceiptStore, InMemoryEscrowStore>:
        Service<WitnessKelEvent, selo_actors::WitnessingUncertainty>,
{
    let op = WitnessKelEvent {
        ticket: WitnessTicket::new(ticket),
        frame: frame.clone(),
        received_at: RECEIVED,
    };
    let settled = settle(pipeline, op).await;
    match settled {
        Outcome::Completed(answer) => match answer.ack {
            WitnessAck::Receipted { .. } => Ok(()),
            WitnessAck::Escrowed { cause } => {
                Err(format!("ticket {ticket} escrowed: {cause:?}").into())
            }
        },
        Outcome::Rejected { reason, .. } => {
            Err(format!("ticket {ticket} rejected: {reason:?}").into())
        }
        Outcome::Uncertain { reason, .. } => {
            Err(format!("ticket {ticket} uncertain: {reason:?}").into())
        }
    }
}

async fn seed_delegation_chain<Gate>(
    pipeline: &mut WitnessReceipting<
        Gate,
        SoftwareWitnessSigner,
        InMemoryReceiptStore,
        InMemoryEscrowStore,
    >,
    wset: &WitnessSet,
    ticket: &mut u64,
) -> Result<Vec<ControllerAid>, Box<dyn Error>>
where
    WitnessReceipting<Gate, SoftwareWitnessSigner, InMemoryReceiptStore, InMemoryEscrowStore>:
        Service<WitnessKelEvent, selo_actors::WitnessingUncertainty>,
{
    let root_cur = controller_key(10)?;
    let root_nxt = controller_key(11)?;
    let root_icp = inception(&root_cur, &root_nxt, wset.clone())?;
    let root_aid = subject_of(&root_icp);
    *ticket += 1;
    witness_event(pipeline, *ticket, &signed_frame(&root_icp, &root_cur, &[])?).await?;

    let mut parent_aid = root_aid;
    let mut parent_prior: SerializedEvent = root_icp;
    let mut parent_key = root_cur;
    let mut parent_sn = 0_u128;
    let mut chain_subjects = Vec::new();
    for depth in 1_u8..=5 {
        let child_cur = controller_key(20 + depth * 2)?;
        let child_nxt = controller_key(21 + depth * 2)?;
        let dip = delegated_inception(&parent_aid, &child_cur, &child_nxt, wset.clone())?;
        let child_aid = subject_of(&dip);
        parent_sn += 1;
        let approval = interaction(
            &parent_prior,
            &parent_aid,
            parent_sn,
            vec![event_seal(&dip, &child_aid, 0)],
        )?;
        *ticket += 1;
        witness_event(
            pipeline,
            *ticket,
            &signed_frame(&approval, &parent_key, &[])?,
        )
        .await?;
        *ticket += 1;
        witness_event(pipeline, *ticket, &signed_frame(&dip, &child_cur, &[])?).await?;
        chain_subjects.push(child_aid.clone());
        parent_aid = child_aid;
        parent_prior = dip;
        parent_key = child_cur;
        parent_sn = 0;
    }
    Ok(chain_subjects)
}

async fn seed_paged_kel<Gate>(
    pipeline: &mut WitnessReceipting<
        Gate,
        SoftwareWitnessSigner,
        InMemoryReceiptStore,
        InMemoryEscrowStore,
    >,
    wset: WitnessSet,
    ticket: &mut u64,
) -> Result<ControllerAid, Box<dyn Error>>
where
    WitnessReceipting<Gate, SoftwareWitnessSigner, InMemoryReceiptStore, InMemoryEscrowStore>:
        Service<WitnessKelEvent, selo_actors::WitnessingUncertainty>,
{
    let paged_cur = controller_key(90)?;
    let paged_nxt = controller_key(91)?;
    let paged_icp = inception(&paged_cur, &paged_nxt, wset)?;
    let paged_aid = subject_of(&paged_icp);
    *ticket += 1;
    witness_event(
        pipeline,
        *ticket,
        &signed_frame(&paged_icp, &paged_cur, &[])?,
    )
    .await?;
    let mut prior = paged_icp;
    for sn in 1..=u128::from(PAGE_LIMIT) {
        let seal = digest_seal(&sn.to_be_bytes())?;
        let ixn = interaction(&prior, &paged_aid, sn, vec![seal])?;
        *ticket += 1;
        witness_event(pipeline, *ticket, &signed_frame(&ixn, &paged_cur, &[])?).await?;
        prior = ixn;
    }
    Ok(paged_aid)
}

#[tokio::test]
async fn hosted_witness_kels_resolves_absent_root_max_delegation_depth_and_multipage_receipts()
-> TestOutcome {
    let witness: WitnessKey = witness_key(7)?;
    let limits = EscrowLimits {
        per_controller: NonZeroU32::new(4).ok_or("zero")?,
        total: NonZeroU32::new(16).ok_or("zero")?,
        time_to_live: Duration::from_secs(60),
    };
    let config = StoreConfig::new(Store::new(InMemoryStore::new())).codec(KelCborCodec::default());
    let app = App::new()
        .store(config)
        .actor(KelEntity)
        .actor(InMemoryReceiptTable::default().stop_on_shutdown())
        .actor(InMemoryEscrowTable::new(limits).stop_on_shutdown())
        .start()
        .await?;
    let receipt_ep = app
        .endpoint::<StopOnShutdown<InMemoryReceiptTable>, _>()
        .ok_or("receipt endpoint")?;
    let escrow_ep = app
        .endpoint::<StopOnShutdown<InMemoryEscrowTable>, _>()
        .ok_or("escrow endpoint")?;
    let receipts = InMemoryReceiptStore::new(receipt_ep);
    let escrow = InMemoryEscrowStore::new(escrow_ep);
    let gate = KelCommitGate::new(
        app.entities::<KelEntity, _>(),
        WitnessCommitTerms {
            witness: witness.aid.clone(),
            admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
            event_limit: KelEventLimit::new(NonZeroU32::MAX),
        },
    );
    let mut pipeline = WitnessReceipting {
        gate,
        signer: SoftwareWitnessSigner::new(witness_pair(7)?)?,
        receipts: receipts.clone(),
        escrow,
    };
    let read_handle = KelReadHandle::new(
        app.entities_read_only::<KelEntity, _>(),
        witness.aid.clone(),
    );
    let mut hosted = HostedWitnessKels::new(read_handle, receipts);

    let absent = controller(1)?;
    let issuer_absent = settle(
        &mut hosted,
        ResolveIssuerVerifiedKel {
            issuer: absent.clone(),
        },
    )
    .await;
    assert!(matches!(issuer_absent, Outcome::Completed(None)));
    let sender_absent = settle(&mut hosted, ResolveSenderVerifiedKel { sender: absent }).await;
    assert!(matches!(sender_absent, Outcome::Completed(None)));

    let wset = WitnessSet::of(&[&witness], 1);
    let mut ticket = 0_u64;
    let chain_subjects = seed_delegation_chain(&mut pipeline, &wset, &mut ticket).await?;

    let depth4_ok = settle(
        &mut hosted,
        ResolveIssuerVerifiedKel {
            issuer: chain_subjects[3].clone(),
        },
    )
    .await;
    let Outcome::Completed(Some(depth4_kel)) = depth4_ok else {
        return Err("depth-4 delegated subject must verify".into());
    };
    assert_eq!(depth4_kel.verified.event_count(), 2);

    let depth5_out = settle(
        &mut hosted,
        ResolveSenderVerifiedKel {
            sender: chain_subjects[4].clone(),
        },
    )
    .await;
    assert!(
        matches!(depth5_out, Outcome::Rejected { .. }),
        "depth-5 delegated subject must be rejected"
    );

    let paged_aid = seed_paged_kel(&mut pipeline, wset, &mut ticket).await?;
    let paged_out = settle(&mut hosted, ResolveSenderVerifiedKel { sender: paged_aid }).await;
    let Outcome::Completed(Some(paged_kel)) = paged_out else {
        return Err("129-event witnessed KEL must verify".into());
    };
    assert_eq!(
        paged_kel.verified.event_count(),
        usize::from(PAGE_LIMIT) + 1,
        "all three 64-entry receipt pages must be read so sn 128 verifies"
    );

    app.shutdown().await?;
    Ok(())
}
