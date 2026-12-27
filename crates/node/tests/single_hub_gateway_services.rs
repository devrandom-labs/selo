//! The gateway services of a hub that reads its own hosted key event logs instead of asking a
//! witness pool: transaction event logs, OAuth grant records, and external mail, on the local
//! hub and on the meshed one.

mod gateway_calls;
#[allow(
    dead_code,
    reason = "reuses the shared deterministic loopback mesh fixtures"
)]
mod mesh_support;

use std::collections::{BTreeMap, BTreeSet};

use bombay::ports::identity::{ActorName, TopicName};
use bombay::ports::topic::TopicSubscriberConfig;
use bombay::prelude::{App, AppLifecycle};
use bombay::remote::{ConfiguredIdentity, RemoteRef, TopicRecv, TopicSubscriber};
use gateway_calls::{GatewayServices, KnownDevices, Witness, authorization_request};
use mesh_support::{
    CALL_TIMEOUT, Fallible, GATEWAY_SEED, HUB_SEED, InfraMesh, LoopbackDeployment, MeshPlacement,
    PUSH_SEED, TestOutcome, infra_aid, infra_key, infra_node,
};
use selo_actors::{OAuthGrantIngress, SoftwareWitnessSigner, TelRegistryIngress};
use selo_bombay::{
    ConsumeParRpcRequest, OAuthGrantRpcRefusal, SeloTopic, TelIlk, TelRevokedNotice,
    TelStatusQuery, VerifiedTelRevokedNotice,
};
use selo_core::InfraNodeAid;
use selo_node::{HubNodeConfig, LocalHubNode, start_local_hub, start_meshed_hub};
use selo_store_conformance::{controller, device};
use tempfile::TempDir;
use tokio::time::timeout;

const OTHER_WITNESS_SEED: u8 = 0xD7;

async fn within<Work: Future>(work: Work) -> Fallible<Work::Output> {
    Ok(timeout(CALL_TIMEOUT, work).await?)
}

fn known_devices() -> Fallible<KnownDevices> {
    Ok(KnownDevices {
        owners: BTreeMap::from([(device(1)?, controller(1)?)]),
    })
}

fn config_serving_the_gateway(witness: InfraNodeAid) -> Fallible<HubNodeConfig> {
    let mut config = HubNodeConfig::standard(witness);
    config.gateway.gateway_aids = BTreeSet::from([infra_aid(GATEWAY_SEED)?]);
    Ok(config)
}

async fn local_hub(folder: &TempDir, seed: u8) -> Fallible<LocalHubNode> {
    let config = config_serving_the_gateway(infra_aid(seed)?)?;
    let signer = SoftwareWitnessSigner::new(infra_key(seed)?)?;
    let start = start_local_hub(folder.path(), config, signer, known_devices()?);
    Ok(Box::pin(within(start)).await??)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_hub_serves_transaction_logs_oauth_grants_and_external_mail() -> TestOutcome {
    let folder = TempDir::new()?;
    let other_folder = TempDir::new()?;
    let hub = local_hub(&folder, HUB_SEED).await?;
    let other = local_hub(&other_folder, OTHER_WITNESS_SEED).await?;

    let services = GatewayServices {
        witness: Witness {
            aid: infra_aid(HUB_SEED)?,
            ingress: hub.witness_ingress(),
        },
        other_witness: Witness {
            aid: infra_aid(OTHER_WITNESS_SEED)?,
            ingress: other.witness_ingress(),
        },
        registry: hub.tel_registry_ingress(),
        oauth: hub.oauth_grant_ingress(),
        mailboxes: hub.mailboxes(),
        device: device(1)?,
        owner: controller(1)?,
    };
    let _revoked = Box::pin(services.drive()).await?;

    Box::pin(within(hub.shutdown())).await??;
    Box::pin(within(other.shutdown())).await??;
    Ok(())
}

/// The app that listens for revocations hosts nothing of its own.
#[derive(Default)]
struct RevocationReader;

#[bombay::actor]
impl RevocationReader {
    fn active(&self) -> bool {
        true
    }
}

/// A node of the mesh that is no gateway, and listens for the hub's revocations.
struct Listener {
    app: AppLifecycle<ConfiguredIdentity<InfraMesh>>,
    oauth: RemoteRef<OAuthGrantIngress, InfraMesh>,
    revocations: TopicSubscriber<TelRevokedNotice, InfraMesh>,
}

async fn listen(deployment: &LoopbackDeployment) -> Fallible<Listener> {
    let app = Box::pin(within(
        App::new()
            .identity(deployment.infra_mesh(PUSH_SEED, MeshPlacement::Connecting)?)
            .actor(RevocationReader)
            .start(),
    ))
    .await??;
    let actor = ActorName::try_from(Box::<str>::from("selo-single-hub-revocations"))
        .map_err(|err| format!("actor name refused: {err:?}"))?;
    let revocations = within(
        app.topic_subscriber::<RevocationReader, TelRevokedNotice, _>(
            TopicName::try_from(SeloTopic::TelRevoked)?,
            TopicSubscriberConfig::standard().with_actor_name(actor),
        ),
    )
    .await??;
    let hub = infra_node(HUB_SEED)?;
    let _admitted = within(revocations.request_replay(&hub, None, CALL_TIMEOUT)).await??;
    Ok(Listener {
        oauth: app.remote(hub),
        app: app.into_lifecycle(),
        revocations,
    })
}

/// The hub announced the revocation of `revoked`, under its own name.
async fn expect_announced(
    revocations: &mut TopicSubscriber<TelRevokedNotice, InfraMesh>,
    revoked: &TelStatusQuery,
) -> TestOutcome {
    let announced = within(revocations.recv()).await?;
    let TopicRecv::Delivered(delivery) = announced else {
        return Err(format!("expected a TelRevokedNotice delivery, got {announced:?}").into());
    };
    let notice = VerifiedTelRevokedNotice::admit(
        &delivery.binding().publisher,
        delivery.payload().clone(),
        &BTreeSet::from([infra_aid(HUB_SEED)?]),
    )?;
    assert_eq!(notice.registry_said(), &revoked.registry_said);
    assert_eq!(notice.subject_said(), &revoked.subject_said);
    Ok(())
}

/// Over the mesh, the pinned gateway reads the revoked credential and stages a request; a node
/// the hub does not know as a gateway is refused the latter.
async fn expect_reachable_over_the_mesh(
    registry: &RemoteRef<TelRegistryIngress, InfraMesh>,
    oauth: &RemoteRef<OAuthGrantIngress, InfraMesh>,
    strangers_oauth: &RemoteRef<OAuthGrantIngress, InfraMesh>,
    revoked: TelStatusQuery,
) -> TestOutcome {
    let standing = within(registry.query_tel_status(revoked)).await???;
    assert_eq!(standing.head.ilk, TelIlk::Rev);

    let request = authorization_request("urn:ietf:params:oauth:request_uri:over-the-mesh");
    let refused = within(strangers_oauth.stage_par(request.clone())).await??;
    assert_eq!(refused, Err(OAuthGrantRpcRefusal::UnauthorizedCaller));
    within(oauth.stage_par(request.clone())).await???;
    let consumed = within(oauth.consume_par(ConsumeParRpcRequest {
        request_uri: request.request_uri,
        client_id: request.client_id.clone(),
    }))
    .await???;
    assert_eq!(consumed.client_id, request.client_id);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_meshed_hub_serves_the_gateway_and_announces_revocations() -> TestOutcome {
    let folder = TempDir::new()?;
    let other_folder = TempDir::new()?;
    let deployment = LoopbackDeployment::establish()?;
    let start = start_meshed_hub(
        folder.path(),
        config_serving_the_gateway(infra_aid(HUB_SEED)?)?,
        deployment.infra_mesh(HUB_SEED, MeshPlacement::Listening)?,
        SoftwareWitnessSigner::new(infra_key(HUB_SEED)?)?,
        known_devices()?,
    );
    let hub = Box::pin(within(start)).await??;
    let other = local_hub(&other_folder, OTHER_WITNESS_SEED).await?;
    let gateway = Box::pin(within(
        App::new()
            .identity(deployment.infra_mesh(GATEWAY_SEED, MeshPlacement::Connecting)?)
            .start(),
    ))
    .await??;
    let mut listener = listen(&deployment).await?;

    let services = GatewayServices {
        witness: Witness {
            aid: infra_aid(HUB_SEED)?,
            ingress: hub.witness_ingress(),
        },
        other_witness: Witness {
            aid: infra_aid(OTHER_WITNESS_SEED)?,
            ingress: other.witness_ingress(),
        },
        registry: hub.tel_registry_ingress(),
        oauth: hub.oauth_grant_ingress(),
        mailboxes: hub.mailboxes(),
        device: device(1)?,
        owner: controller(1)?,
    };
    let revoked = Box::pin(services.drive()).await?;
    expect_announced(&mut listener.revocations, &revoked).await?;
    let hub_node = infra_node(HUB_SEED)?;
    Box::pin(expect_reachable_over_the_mesh(
        &gateway.remote(hub_node.clone()),
        &gateway.remote(hub_node),
        &listener.oauth,
        revoked,
    ))
    .await?;

    drop(listener.revocations);
    within(listener.app.shutdown()).await??;
    within(gateway.shutdown()).await??;
    Box::pin(within(hub.shutdown())).await??;
    Box::pin(within(other.shutdown())).await??;
    Ok(())
}
