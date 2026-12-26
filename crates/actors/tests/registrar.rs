//! End-to-end tests for [`HandleEntity`], [`RegistrarIngress`], and [`HostedDirectoryAllowlists`]:
//! - Concurrent racing `claim_handle` calls serialize on `HandleAggregateId` (exact 1 winner,
//!   loser gets `RegistrarRefusal::HandleTaken { holder }`);
//! - Forged/mismatched handle binding rejected with `RegistrarRefusal::InvalidClaimBinding`;
//! - Delegated sub-AID rejected with `RegistrarRefusal::UnauthorizedController`;
//! - Stale/rotated key (truncated KEL replay) rejected with `RegistrarRefusal::UnauthorizedController`;
//! - Live `publish_directory` updates `BadaDirectoryEntity` + `HostedDirectoryAllowlists`,
//!   while replayed/stale BADA replies fail with `RegistrarRefusal::StaleOrReplayedClaim`.

mod directory_fixtures;
mod kel_fixtures;

use std::collections::BTreeMap;
use std::error::Error;
use std::future::Future;
use std::io;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::time::Duration;

use bombay::MailboxCapacity;
use bombay::actors::external::{Outcome, Service};
use bombay::durable::{AggregateHosting, StoreConfig};
use bombay::ports::identity::ProtocolName;
use bombay::prelude::*;
use bombay::remote::OperationMutability;
use cesr::core::matter::code::DigestCode;
use cesr::crypto::digest;
use directory_fixtures::{ADD, CUT, RootController};
use kel_fixtures::{
    WitnessSet, controller_key, delegated_inception, event_seal, inception, interaction,
    signed_frame, subject_of,
};
use keri::KeyStateSnapshot;
use mnesis_inmemory::InMemoryStore;
use mnesis_store::Store;
use selo_actors::{
    BadaDirectoryEntity, DirectoryEntryLimit, HANDLE_CLAIM_ROUTE, HandleEntity,
    HostedDirectoryAllowlists, KelCborCodec, ReadTrustedSenders, RegistrarBackend,
    RegistrarIngress, RegistrarWorker, ResolveControllerKeyState, ResolvedControllerState,
    StoreFault, canonical_handle_claim_payload,
};
use selo_bombay::{
    BadaRevisionReceipt, DEVICE_DIRECTORY_ROLE, DeviceDirectoryPublication, DeviceStanding,
    DeviceStandingQuery, HandleClaim, HandleClaimReceipt, HandleResolution, NormalizedHandle,
    REGISTRAR_PROTOCOL, RegistrarRefusal, TRUSTED_MAILBOX_SENDER_ROLE,
};
use selo_core::{CesrFrame, ControllerAid, DeviceNodeAid, SenderAid, SequenceNo};
use selo_verify::{VerificationPolicy, Verifier};
use tokio::time::timeout;

type TestOutcome = Result<(), Box<dyn Error>>;
type StopRegistrar = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = TestOutcome>>>>;

async fn within<Work: Future>(work: Work) -> Result<Work::Output, Box<dyn Error>> {
    Ok(timeout(Duration::from_secs(10), work).await?)
}

fn handle_claim_body(
    controller: &ControllerAid,
    handle: &NormalizedHandle,
    second: u8,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let payload = canonical_handle_claim_payload(controller, handle);
    let render = |size: usize, said: &str| {
        format!(
            r#"{{"v":"KERI10JSON{size:06x}_","t":"rpy","d":"{said}","dt":"2026-10-01T00:00:{second:02}.000000+00:00","r":"{HANDLE_CLAIM_ROUTE}","a":{payload}}}"#
        )
    };
    let placeholder = "#".repeat(44);
    let size = render(0, &placeholder).len();
    let said = digest(
        DigestCode::Blake3_256,
        render(size, &placeholder).as_bytes(),
    )?
    .to_qb64();
    Ok(render(size, &said).into_bytes())
}

fn signed_handle_claim(
    controller: &RootController,
    handle: &NormalizedHandle,
    second: u8,
) -> Result<HandleClaim, Box<dyn Error>> {
    let body = handle_claim_body(&controller.aid, handle, second)?;
    let root_signed_reply = controller.signs(&body)?;
    Ok(HandleClaim {
        handle: handle.clone(),
        controller: controller.aid.clone(),
        root_signed_reply,
    })
}

#[derive(Default)]
struct KeyStateDirectory {
    states: BTreeMap<ControllerAid, KeyStateSnapshot>,
}

#[bombay::actor]
impl KeyStateDirectory {
    fn put(&mut self, controller: ControllerAid, state: KeyStateSnapshot) {
        self.states.insert(controller, state);
    }

    fn get(&self, controller: ControllerAid) -> Option<KeyStateSnapshot> {
        self.states.get(&controller).cloned()
    }
}

#[derive(Clone)]
struct LiveKeyStates {
    actor: ActorRef<KeyStateDirectory>,
}

impl Service<ResolveControllerKeyState, StoreFault> for LiveKeyStates {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        service: Self,
        operation: ResolveControllerKeyState,
    ) -> Outcome<ResolveControllerKeyState, StoreFault> {
        match service.actor.get(operation.controller.clone()).await {
            Ok(Some(snapshot)) => Outcome::Completed(ResolvedControllerState::clean(snapshot)),
            Ok(None) => Outcome::Rejected {
                operation,
                reason: StoreFault::new(io::Error::other("unknown controller key state")),
            },
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

struct RunningRegistrar {
    ingress: ActorRef<RegistrarIngress>,
    key_states: ActorRef<KeyStateDirectory>,
    allowlists: HostedDirectoryAllowlists<InMemoryStore>,
    stop: StopRegistrar,
}

impl RunningRegistrar {
    async fn start() -> Result<Self, Box<dyn Error>> {
        let capacity = MailboxCapacity::new(16)?;
        let store =
            StoreConfig::new(Store::new(InMemoryStore::new())).codec(KelCborCodec::default());
        let entry_limit = DirectoryEntryLimit::new(NonZeroU32::new(64).ok_or("non-zero limit")?);
        let handle_family = ProtocolName::try_from(Box::<str>::from("selo-handle"))
            .map_err(|err| format!("invalid handle family: {err:?}"))?;
        let dir_family = ProtocolName::try_from(Box::<str>::from("selo-bada-directory"))
            .map_err(|err| format!("invalid directory family: {err:?}"))?;
        let app = within(
            App::new()
                .mailbox_capacity(capacity)
                .store(store)
                .actor(AggregateHosting::new(HandleEntity).family(handle_family))
                .actor(AggregateHosting::new(BadaDirectoryEntity).family(dir_family))
                .actor(KeyStateDirectory::default())
                .actor_with(move |ctx| {
                    let backend = RegistrarBackend::new(
                        ctx.entities::<HandleEntity, _>(),
                        ctx.entities::<BadaDirectoryEntity, _>(),
                        LiveKeyStates {
                            actor: ctx.actor::<KeyStateDirectory, _>(),
                        },
                        entry_limit,
                    );
                    RegistrarWorker::new(capacity)
                        .stop_on_shutdown()
                        .with_interpreter(move || backend.clone())
                })
                .actor_with(|ctx| {
                    RegistrarIngress::new(ctx.actor::<StopOnShutdown<RegistrarWorker>, _>())
                })
                .start(),
        )
        .await??;

        let ingress = app.actor::<RegistrarIngress, _>();
        let key_states = app.actor::<KeyStateDirectory, _>();
        let allowlists =
            HostedDirectoryAllowlists::new(app.entities_read_only::<BadaDirectoryEntity, _>());
        Ok(Self {
            ingress,
            key_states,
            allowlists,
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
fn registrar_protocol_and_read_only_mutability_match_spec() {
    assert_eq!(
        <RegistrarIngress as bombay::remote::RemoteProtocol>::PROTOCOL,
        REGISTRAR_PROTOCOL
    );
    assert_eq!(
        <RegistrarIngress as bombay::remote::RemoteProtocol>::operation_mutability(
            "resolve_handle"
        ),
        Some(OperationMutability::ReadOnly)
    );
    assert_eq!(
        <RegistrarIngress as bombay::remote::RemoteProtocol>::operation_mutability(
            "resolve_trusted_senders"
        ),
        Some(OperationMutability::ReadOnly)
    );
    assert_eq!(
        <RegistrarIngress as bombay::remote::RemoteProtocol>::operation_mutability(
            "device_standing"
        ),
        Some(OperationMutability::ReadOnly)
    );
    assert_eq!(
        <RegistrarIngress as bombay::remote::RemoteProtocol>::operation_mutability("claim_handle"),
        Some(OperationMutability::Mutating)
    );
}

#[tokio::test]
async fn concurrent_racing_handle_claims_have_one_winner_and_idempotent_retry() -> TestOutcome {
    let registrar = RunningRegistrar::start().await?;
    let alice = RootController::incept(1)?;
    let bob = RootController::incept(20)?;
    within(
        registrar
            .key_states
            .put(alice.aid.clone(), alice.key_state()?),
    )
    .await??;
    within(registrar.key_states.put(bob.aid.clone(), bob.key_state()?)).await??;

    let handle = NormalizedHandle::parse("alice@selo.id")?;
    assert_eq!(
        within(registrar.ingress.resolve_handle(handle.clone())).await??,
        Ok(HandleResolution::Unclaimed)
    );

    let alice_claim = signed_handle_claim(&alice, &handle, 1)?;
    let bob_claim = signed_handle_claim(&bob, &handle, 2)?;
    let (alice_res, bob_res) = tokio::join!(
        registrar.ingress.claim_handle(alice_claim.clone()),
        registrar.ingress.claim_handle(bob_claim),
    );
    let alice_res = alice_res?;
    let bob_res = bob_res?;

    let (winner, winner_claim, loser_res) = match (&alice_res, &bob_res) {
        (Ok(receipt), Err(_)) => (receipt.clone(), alice_claim, bob_res),
        (Err(_), Ok(receipt)) => (
            receipt.clone(),
            signed_handle_claim(&bob, &handle, 2)?,
            alice_res,
        ),
        other => return Err(format!("expected exactly one winner, got {other:?}").into()),
    };
    assert_eq!(
        loser_res,
        Err(RegistrarRefusal::HandleTaken {
            holder: winner.controller.clone(),
        })
    );

    // Repeating the winner's exact signed claim is idempotent.
    assert_eq!(
        within(registrar.ingress.claim_handle(winner_claim.clone())).await??,
        Ok(HandleClaimReceipt {
            handle: handle.clone(),
            controller: winner.controller.clone(),
        })
    );

    let resolved = within(registrar.ingress.resolve_handle(handle)).await???;
    match resolved {
        HandleResolution::Claimed { record } => {
            assert_eq!(record.controller, winner.controller);
            assert_eq!(record.root_signed_reply, winner_claim.root_signed_reply);
        }
        HandleResolution::Unclaimed => return Err("claimed handle resolved as unclaimed".into()),
    }

    registrar.shutdown().await
}

#[tokio::test]
async fn stale_rotated_key_forged_binding_and_delegated_aid_are_rejected() -> TestOutcome {
    let registrar = RunningRegistrar::start().await?;
    let mut alice = RootController::incept(30)?;
    let handle_a = NormalizedHandle::parse("alice@selo.id")?;
    let handle_b = NormalizedHandle::parse("other@selo.id")?;

    // Sign a handle claim and directory reply BEFORE rotating, then rotate Alice's KEL.
    let stale_claim = signed_handle_claim(&alice, &handle_a, 1)?;
    let org = RootController::incept(40)?;
    let stale_dir_reply = alice.replies(ADD, TRUSTED_MAILBOX_SENDER_ROLE, &org.identifier(), 1)?;
    alice.rotate()?;
    within(
        registrar
            .key_states
            .put(alice.aid.clone(), alice.key_state()?),
    )
    .await??;

    // 1. Truncated/stale KEL replay: old sn=0 key rejected against live sn=1 witness state.
    assert_eq!(
        within(registrar.ingress.claim_handle(stale_claim)).await??,
        Err(RegistrarRefusal::UnauthorizedController)
    );
    assert_eq!(
        within(
            registrar
                .ingress
                .publish_directory(DeviceDirectoryPublication {
                    controller: alice.aid.clone(),
                    root_signed_reply: stale_dir_reply,
                })
        )
        .await??,
        Err(RegistrarRefusal::UnauthorizedController)
    );

    // 2. Binding mismatch: reply signed for handle_a submitted under handle_b fails closed.
    let claim_for_a = signed_handle_claim(&alice, &handle_a, 2)?;
    assert_eq!(
        within(registrar.ingress.claim_handle(HandleClaim {
            handle: handle_b.clone(),
            controller: alice.aid.clone(),
            root_signed_reply: claim_for_a.root_signed_reply,
        }))
        .await??,
        Err(RegistrarRefusal::InvalidClaimBinding)
    );

    // 3. Delegated sub-AID is refused for both handle claims and root directory updates.
    let del_state = delegated_child_key_state(&alice)?;
    let del_aid = ControllerAid::new(del_state.view().prefix().clone().into_static())?;
    within(registrar.key_states.put(del_aid.clone(), del_state)).await??;
    let dummy_reply = CesrFrame::new(bytes::Bytes::from_static(b"{}"))?;
    assert_eq!(
        within(registrar.ingress.claim_handle(HandleClaim {
            handle: handle_b,
            controller: del_aid.clone(),
            root_signed_reply: dummy_reply.clone(),
        }))
        .await??,
        Err(RegistrarRefusal::UnauthorizedController)
    );
    assert_eq!(
        within(
            registrar
                .ingress
                .publish_directory(DeviceDirectoryPublication {
                    controller: del_aid,
                    root_signed_reply: dummy_reply,
                })
        )
        .await??,
        Err(RegistrarRefusal::UnauthorizedController)
    );

    registrar.shutdown().await
}

#[tokio::test]
async fn publish_directory_updates_hosted_allowlists_and_enforces_bada_monotonic_anti_replay()
-> TestOutcome {
    let registrar = RunningRegistrar::start().await?;
    let alice = RootController::incept(50)?;
    let org = RootController::incept(60)?;
    let org_sender = SenderAid::from(org.aid.clone());
    within(
        registrar
            .key_states
            .put(alice.aid.clone(), alice.key_state()?),
    )
    .await??;

    let add_t2 = alice.replies(
        ADD,
        TRUSTED_MAILBOX_SENDER_ROLE,
        org_sender.as_identifier(),
        2,
    )?;
    let add_t1 = alice.replies(
        ADD,
        TRUSTED_MAILBOX_SENDER_ROLE,
        org_sender.as_identifier(),
        1,
    )?;
    let cut_t3 = alice.replies(
        CUT,
        TRUSTED_MAILBOX_SENDER_ROLE,
        org_sender.as_identifier(),
        3,
    )?;

    assert_eq!(
        within(
            registrar
                .ingress
                .publish_directory(DeviceDirectoryPublication {
                    controller: alice.aid.clone(),
                    root_signed_reply: add_t2,
                })
        )
        .await??,
        Ok(BadaRevisionReceipt {
            controller: alice.aid.clone(),
            kel_sn: SequenceNo::new(0),
        })
    );

    // Both RegistrarIngress read-only query and HostedDirectoryAllowlists reflect the org.
    assert_eq!(
        within(registrar.ingress.resolve_trusted_senders(alice.aid.clone())).await??,
        Ok(vec![org_sender.clone()])
    );
    let mut allowlist_service = registrar.allowlists.clone();
    let looked_up = HostedDirectoryAllowlists::run(
        allowlist_service.prepare(),
        ReadTrustedSenders {
            controller: alice.aid.clone(),
        },
    )
    .await;
    match looked_up {
        Outcome::Completed(senders) => {
            assert_eq!(
                senders.iter().cloned().collect::<Vec<_>>(),
                vec![org_sender]
            );
        }
        Outcome::Rejected { .. } => return Err("allowlist lookup rejected".into()),
        Outcome::Uncertain { .. } => return Err("allowlist lookup uncertain".into()),
    }

    // Earlier timestamp reply at same establishment sn is rejected as stale/replayed.
    assert_eq!(
        within(
            registrar
                .ingress
                .publish_directory(DeviceDirectoryPublication {
                    controller: alice.aid.clone(),
                    root_signed_reply: add_t1,
                })
        )
        .await??,
        Err(RegistrarRefusal::StaleOrReplayedClaim)
    );

    // Later /end/role/cut withdraws the org from TrustedMailboxSenders.
    assert_eq!(
        within(
            registrar
                .ingress
                .publish_directory(DeviceDirectoryPublication {
                    controller: alice.aid.clone(),
                    root_signed_reply: cut_t3,
                })
        )
        .await??,
        Ok(BadaRevisionReceipt {
            controller: alice.aid.clone(),
            kel_sn: SequenceNo::new(0),
        })
    );
    assert_eq!(
        within(registrar.ingress.resolve_trusted_senders(alice.aid.clone())).await??,
        Ok(Vec::new())
    );

    registrar.shutdown().await
}

#[tokio::test]
async fn device_standing_tracks_bada_add_and_cut_via_read_only_query() -> TestOutcome {
    let registrar = RunningRegistrar::start().await?;
    let alice = RootController::incept(55)?;
    let device_owner = RootController::incept(65)?;
    within(
        registrar
            .key_states
            .put(alice.aid.clone(), alice.key_state()?),
    )
    .await??;

    let device = DeviceNodeAid::new(device_owner.identifier())?;
    let standing_query = DeviceStandingQuery {
        controller: alice.aid.clone(),
        device: device.clone(),
    };
    assert_eq!(
        within(registrar.ingress.device_standing(standing_query.clone())).await??,
        Ok(DeviceStanding::Unlisted)
    );
    let add_dev = alice.replies(ADD, DEVICE_DIRECTORY_ROLE, device.as_identifier(), 1)?;
    within(
        registrar
            .ingress
            .publish_directory(DeviceDirectoryPublication {
                controller: alice.aid.clone(),
                root_signed_reply: add_dev,
            }),
    )
    .await???;
    assert_eq!(
        within(registrar.ingress.device_standing(standing_query.clone())).await??,
        Ok(DeviceStanding::Listed)
    );
    let cut_dev = alice.replies(CUT, DEVICE_DIRECTORY_ROLE, device.as_identifier(), 2)?;
    within(
        registrar
            .ingress
            .publish_directory(DeviceDirectoryPublication {
                controller: alice.aid.clone(),
                root_signed_reply: cut_dev,
            }),
    )
    .await???;
    assert_eq!(
        within(registrar.ingress.device_standing(standing_query)).await??,
        Ok(DeviceStanding::Withdrawn)
    );

    registrar.shutdown().await
}

fn delegated_child_key_state(_root: &RootController) -> Result<KeyStateSnapshot, Box<dyn Error>> {
    let (del_curr, del_next) = (controller_key(70)?, controller_key(71)?);
    let (child_curr, child_next) = (controller_key(72)?, controller_key(73)?);
    let del_icp = inception(&del_curr, &del_next, WitnessSet::none())?;
    let del_aid = subject_of(&del_icp);
    let dip = delegated_inception(&del_aid, &child_curr, &child_next, WitnessSet::none())?;
    let seal = event_seal(&dip, &subject_of(&dip), 0);
    let ixn = interaction(&del_icp, &del_aid, 1, vec![seal])?;
    let del_stream = [
        signed_frame(&del_icp, &del_curr, &[])?.into_bytes(),
        signed_frame(&ixn, &del_curr, &[])?.into_bytes(),
    ]
    .concat();
    let del_kel = Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&del_stream)?;
    let child_frame = signed_frame(&dip, &child_curr, &[])?;
    let child_kel = Verifier::new(VerificationPolicy::standard())
        .verify_delegated_kel_stream(child_frame.as_bytes(), &del_kel)?;
    Ok(child_kel.snapshot().clone())
}
