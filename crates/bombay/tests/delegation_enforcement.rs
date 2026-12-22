//! What a verified delegation chain permits right now: every refusal of
//! `DelegationAuthority::authorize`, and its enforcement on each inbound and forwarded request
//! of `SeloMeshIdentity`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;

use bombay::ports::identity::{
    ActorHost, AuthorityTime, AuthorizationDenial, CallerSession, DelegationChain, DelegationDepth,
    DelegationGrant, DelegationLimits, DelegationRoot, DeploymentId, DiscoveryEpoch,
    EvidenceClaims, ForwardingProvenance, ForwardingRefusal, GrantId, GrantParent, GrantRefusal,
    HostedActor, HostingGrant, IdentityNameError, IssuerAuthority, NodeAid, Operation,
    OperationPermission, PrincipalAid, ProofEvidence, RequestBinding, RequestScope, ScopedActorId,
    VerificationEpoch,
};
use bombay::remote::{
    ConnectionEndpoints, CredentialSource, HIGH_ASSURANCE_MESH_WIRE_LIMITS, MeshIdentity, Network,
    OwnedResponderAuthority,
};
use keri_events::{BasicPrefix, Identifier};
use selo_bombay::{
    DelegationAuthority, MeshAuthority, SeloMeshConfig, SeloMeshIdentity, StaticDelegationSource,
    VerifiedKelDirectory, bootstrap_infra_node_aid, controller_mesh_principal, infra_mesh_node,
};
use selo_core::{
    ControllerAid, KeyAlgorithm, KeyTransferability, SecretSeed, Signer, SoftwareKeyPair,
};
use selo_verify::{VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;
type GatewayMesh = SeloMeshIdentity<
    SoftwareKeyPair,
    Arc<VerifiedKelDirectory>,
    Arc<StaticDelegationSource>,
    DeploymentAuthority,
>;

const ONE: NonZeroUsize = NonZeroUsize::MIN;
const TWO: NonZeroUsize = match NonZeroUsize::new(2) {
    Some(value) => value,
    None => unreachable!(),
};
const DEPLOYMENT: &str = "selo-prod";
const RELAY: &str = "selo.relay";
const WITNESS: &str = "selo.witness";
const ENQUEUE: &str = "enqueue";
const SUBMIT_EVENT: &str = "submit_event";
const CONTROLLER_REVISION: u64 = 3;
const BROKER_REVISION: u64 = 5;
const NOW: AuthorityTime = AuthorityTime(10);
const GRANT_EXPIRY: AuthorityTime = AuthorityTime(32);
const ENVELOPE_EXPIRY: AuthorityTime = AuthorityTime(60);
const GATEWAY_SEED: u8 = 0x24;

fn name<N: TryFrom<Box<str>, Error = IdentityNameError>>(
    value: &str,
) -> Result<N, Box<dyn std::error::Error>> {
    N::try_from(Box::from(value))
        .map_err(|err| format!("invalid test name {value}: {err:?}").into())
}

fn keypair(
    transferability: KeyTransferability,
    seed_byte: u8,
) -> Result<SoftwareKeyPair, Box<dyn std::error::Error>> {
    let mut seed = [seed_byte; 32];
    let secret = SecretSeed::from_bytes(&mut seed)?;
    Ok(SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        transferability,
        secret,
    )?)
}

fn controller_principal(seed_byte: u8) -> Result<PrincipalAid, Box<dyn std::error::Error>> {
    let verifying_key =
        keypair(KeyTransferability::Transferable, seed_byte)?.current_verifying_key()?;
    Ok(controller_mesh_principal(&ControllerAid::new(
        Identifier::Basic(BasicPrefix::from_matter(
            verifying_key.as_matter().clone().into_static(),
        )),
    )?)?)
}

fn infra_node(seed_byte: u8) -> Result<NodeAid, Box<dyn std::error::Error>> {
    let key = keypair(KeyTransferability::NonTransferable, seed_byte)?;
    Ok(infra_mesh_node(&bootstrap_infra_node_aid(&key)?)?)
}

/// The root a deployment configures and the issuer state it currently observes.
#[derive(Clone)]
struct LiveDelegation {
    deployment: DeploymentId,
    root_issuer: PrincipalAid,
    root_expires_at: AuthorityTime,
    depth: DelegationDepth,
    root_scopes: BTreeSet<RequestScope>,
    issuers: BTreeMap<PrincipalAid, IssuerAuthority>,
}

impl LiveDelegation {
    fn authority(&self) -> DelegationAuthority {
        DelegationAuthority {
            root: DelegationRoot {
                deployment: self.deployment.clone(),
                issuer: self.root_issuer.clone(),
                expires_at: self.root_expires_at,
                depth: self.depth,
                scopes: self.root_scopes.clone(),
            },
            issuers: self.issuers.clone(),
        }
    }
}

/// A controller that delegates through one broker to one caller of an actor on `target`.
struct Parties {
    controller: PrincipalAid,
    broker: PrincipalAid,
    caller: PrincipalAid,
    stranger: PrincipalAid,
    target: NodeAid,
}

impl Parties {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            controller: controller_principal(0x33)?,
            broker: controller_principal(0x44)?,
            caller: controller_principal(0x11)?,
            stranger: controller_principal(0x55)?,
            target: infra_node(0x22)?,
        })
    }

    fn request(
        &self,
        protocol: &str,
        operation: &str,
    ) -> Result<RequestBinding, Box<dyn std::error::Error>> {
        Ok(RequestBinding {
            caller: CallerSession {
                principal: self.caller.clone(),
                runtime: name("caller-rt")?,
            },
            deployment: name(DEPLOYMENT)?,
            scope: RequestScope {
                tenant: name("selo-tenant")?,
                actor: ScopedActorId {
                    controller: self.controller.clone(),
                    name: name("node")?,
                },
                protocol: name(protocol)?,
                operation: Operation {
                    name: name(operation)?,
                    permission: OperationPermission::Send,
                },
            },
            target: ActorHost {
                node: self.target.clone(),
                runtime: name("target-rt")?,
                generation: 1,
            },
            sequence: 7,
            grant_issuer: self.broker.clone(),
            authority_revision: BROKER_REVISION,
            forwarding: None,
        })
    }

    /// Controller grants `scope` to the broker, which grants it on to the caller until
    /// `leaf_expires_at`.
    fn chain(
        &self,
        scope: &RequestScope,
        leaf_expires_at: AuthorityTime,
    ) -> Result<DelegationChain, Box<dyn std::error::Error>> {
        let root_id: GrantId = "EGZpeHR1cmUtcGFyZW50AAAAAAAAAAAAAAAAAAAAAAAA".parse()?;
        let leaf_id: GrantId = "EGZpeHR1cmUtbGVhZgAAAAAAAAAAAAAAAAAAAAAAAAAA".parse()?;
        let grants = vec![
            DelegationGrant {
                id: root_id.clone(),
                deployment: name(DEPLOYMENT)?,
                parent: GrantParent::Root,
                issuer: self.controller.clone(),
                subject: self.broker.clone(),
                issuer_revision: CONTROLLER_REVISION,
                expires_at: GRANT_EXPIRY,
                scopes: BTreeSet::from([scope.clone()]),
            },
            DelegationGrant {
                id: leaf_id,
                deployment: name(DEPLOYMENT)?,
                parent: GrantParent::Delegated(root_id),
                issuer: self.broker.clone(),
                subject: self.caller.clone(),
                issuer_revision: BROKER_REVISION,
                expires_at: leaf_expires_at,
                scopes: BTreeSet::from([scope.clone()]),
            },
        ];
        chain_of(grants)
    }

    /// Controller grants `scope` straight to the caller, with no broker between them.
    fn direct_chain(
        &self,
        scope: &RequestScope,
    ) -> Result<DelegationChain, Box<dyn std::error::Error>> {
        chain_of(vec![DelegationGrant {
            id: "EGZpeHR1cmUtcGFyZW50AAAAAAAAAAAAAAAAAAAAAAAA".parse()?,
            deployment: name(DEPLOYMENT)?,
            parent: GrantParent::Root,
            issuer: self.controller.clone(),
            subject: self.caller.clone(),
            issuer_revision: CONTROLLER_REVISION,
            expires_at: GRANT_EXPIRY,
            scopes: BTreeSet::from([scope.clone()]),
        }])
    }

    /// A request the controller's own direct grant would name as its issuer.
    fn direct_request(&self) -> Result<RequestBinding, Box<dyn std::error::Error>> {
        let mut request = self.request(RELAY, ENQUEUE)?;
        request.grant_issuer = self.controller.clone();
        request.authority_revision = CONTROLLER_REVISION;
        Ok(request)
    }

    /// The deployment's root over both protocols, with controller and broker active at the
    /// revisions their grants were issued under.
    fn live(&self) -> Result<LiveDelegation, Box<dyn std::error::Error>> {
        Ok(LiveDelegation {
            deployment: name(DEPLOYMENT)?,
            root_issuer: self.controller.clone(),
            root_expires_at: GRANT_EXPIRY,
            depth: DelegationDepth::Exactly(TWO),
            root_scopes: BTreeSet::from([
                self.request(RELAY, ENQUEUE)?.scope,
                self.request(WITNESS, SUBMIT_EVENT)?.scope,
            ]),
            issuers: BTreeMap::from([
                (
                    self.controller.clone(),
                    IssuerAuthority::Active {
                        revision: CONTROLLER_REVISION,
                    },
                ),
                (
                    self.broker.clone(),
                    IssuerAuthority::Active {
                        revision: BROKER_REVISION,
                    },
                ),
            ]),
        })
    }
}

fn chain_of(grants: Vec<DelegationGrant>) -> Result<DelegationChain, Box<dyn std::error::Error>> {
    DelegationChain::new(
        grants,
        DelegationLimits {
            depth: TWO,
            scopes_per_grant: ONE,
        },
    )
    .map_err(|refusal| format!("test chain is malformed: {refusal:?}").into())
}

/// Admits every request and relay it is asked about, so only the delegation check can refuse.
struct DeploymentAuthority {
    delegation: Option<LiveDelegation>,
}

impl MeshAuthority for DeploymentAuthority {
    fn responder_authority(&self, request: &RequestBinding) -> Option<OwnedResponderAuthority> {
        Some(OwnedResponderAuthority {
            hosting: HostingGrant {
                deployment: request.deployment.clone(),
                target: HostedActor {
                    actor: request.scope.actor.clone(),
                    placement: request.target.clone(),
                },
                controller_revision: CONTROLLER_REVISION,
                expires_at: GRANT_EXPIRY,
            },
            controller: IssuerAuthority::Active {
                revision: CONTROLLER_REVISION,
            },
            authoritative_epoch: None,
        })
    }

    fn delegation_authority(&self, _request: &RequestBinding) -> Option<DelegationAuthority> {
        self.delegation.as_ref().map(LiveDelegation::authority)
    }

    fn authorize_inbound(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial> {
        Ok(())
    }

    fn authorize_forwarding(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), ForwardingRefusal> {
        Ok(())
    }
}

/// A gateway node whose authority clock reads `now` and whose deployment reports
/// `delegation`.
fn gateway_mesh(
    now: AuthorityTime,
    delegation: Option<LiveDelegation>,
) -> Result<GatewayMesh, Box<dyn std::error::Error>> {
    let key = keypair(KeyTransferability::NonTransferable, GATEWAY_SEED)?;
    let trusted = BTreeSet::from([bootstrap_infra_node_aid(&key)?]);
    let directory = Arc::new(VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        trusted.clone(),
        VerificationEpoch(1),
        now,
    ));
    Ok(SeloMeshIdentity::bootstrap_infra(
        key,
        directory,
        Arc::new(StaticDelegationSource::empty()),
        DeploymentAuthority { delegation },
        SeloMeshConfig {
            deployment: name(DEPLOYMENT)?,
            tenant: name("selo-tenant")?,
            network: Network::client(
                ConnectionEndpoints {
                    addresses: vec!["tls/127.0.0.1:7447".to_owned()],
                    certificate: CredentialSource::Base64(Box::from("AA==")),
                    private_key: CredentialSource::Base64(Box::from("AA==")),
                },
                CredentialSource::Base64(Box::from("AA==")),
            ),
            discovery_epoch: DiscoveryEpoch::Volatile,
            discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("nonzero ttl")?,
            proof_ttl_ticks: NonZeroU64::new(50).ok_or("nonzero proof ttl")?,
            wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
        },
        &trusted,
    )?)
}

/// Claims of a freshly signed request envelope resting on `delegation`.
fn fresh_claims(request: &RequestBinding, delegation: DelegationChain) -> EvidenceClaims {
    EvidenceClaims {
        epoch: VerificationEpoch(1),
        expires_at: ENVELOPE_EXPIRY,
        proof: ProofEvidence::Request {
            binding: request.clone(),
            delegation,
        },
    }
}

/// `request` as relayed through `mesh` acting as its single gateway.
fn relayed_through(
    mesh: &GatewayMesh,
    request: &RequestBinding,
) -> Result<RequestBinding, Box<dyn std::error::Error>> {
    let mut relayed = request.clone();
    relayed.forwarding = Some(ForwardingProvenance::single_hop(
        mesh.node_aid().clone(),
        name("gateway-rt")?,
    ));
    Ok(relayed)
}

#[test]
fn a_chain_for_the_exact_operation_is_authorized_until_its_grant_expires() -> TestOutcome {
    let parties = Parties::new()?;
    let request = parties.request(RELAY, ENQUEUE)?;
    let chain = parties.chain(&request.scope, AuthorityTime(12))?;
    let authority = parties.live()?.authority();

    assert_eq!(authority.authorize(&chain, &request, NOW), Ok(()));
    assert_eq!(
        authority.authorize(&chain, &request, AuthorityTime(11)),
        Ok(())
    );
    assert_eq!(
        authority.authorize(&chain, &request, AuthorityTime(12)),
        Err(GrantRefusal::Expired)
    );
    assert_eq!(
        authority.authorize(&chain, &request, AuthorityTime(u64::MAX)),
        Err(GrantRefusal::Expired)
    );
    Ok(())
}

#[test]
fn the_root_grant_expiring_refuses_a_chain_whose_leaf_is_still_live() -> TestOutcome {
    let parties = Parties::new()?;
    let request = parties.request(RELAY, ENQUEUE)?;
    let chain = parties.chain(&request.scope, GRANT_EXPIRY)?;
    let authority = parties.live()?.authority();

    assert_eq!(
        authority.authorize(&chain, &request, AuthorityTime(31)),
        Ok(())
    );
    assert_eq!(
        authority.authorize(&chain, &request, GRANT_EXPIRY),
        Err(GrantRefusal::Expired)
    );
    Ok(())
}

#[test]
fn a_grant_for_another_operation_is_refused() -> TestOutcome {
    let parties = Parties::new()?;
    let enqueue = parties.request(RELAY, ENQUEUE)?;
    let chain = parties.chain(&enqueue.scope, GRANT_EXPIRY)?;
    let authority = parties.live()?.authority();

    let submit_event = parties.request(WITNESS, SUBMIT_EVENT)?;
    assert_eq!(
        authority.authorize(&chain, &submit_event, NOW),
        Err(GrantRefusal::WrongOperation)
    );

    let mut administer = enqueue.clone();
    administer.scope.operation.permission = OperationPermission::Administer;
    assert_eq!(
        authority.authorize(&chain, &administer, NOW),
        Err(GrantRefusal::WrongOperation)
    );

    let mut other_tenant = enqueue;
    other_tenant.scope.tenant = name("other-tenant")?;
    assert_eq!(
        authority.authorize(&chain, &other_tenant, NOW),
        Err(GrantRefusal::WrongOperation)
    );
    Ok(())
}

#[test]
fn a_grant_from_a_revoked_rotated_or_unknown_issuer_is_refused() -> TestOutcome {
    let parties = Parties::new()?;
    let request = parties.request(RELAY, ENQUEUE)?;
    let chain = parties.chain(&request.scope, GRANT_EXPIRY)?;
    let rotated = |revision: u64| IssuerAuthority::Active {
        revision: revision + 1,
    };

    for (issuer, standing, refusal) in [
        (
            &parties.broker,
            Some(IssuerAuthority::Revoked),
            GrantRefusal::Revoked,
        ),
        (
            &parties.controller,
            Some(IssuerAuthority::Revoked),
            GrantRefusal::Revoked,
        ),
        (
            &parties.broker,
            Some(rotated(BROKER_REVISION)),
            GrantRefusal::Stale,
        ),
        (
            &parties.controller,
            Some(rotated(CONTROLLER_REVISION)),
            GrantRefusal::Stale,
        ),
        (&parties.broker, None, GrantRefusal::UnknownIssuer),
        (&parties.controller, None, GrantRefusal::UnknownIssuer),
    ] {
        let mut live = parties.live()?;
        live.issuers.remove(issuer);
        live.issuers
            .extend(standing.map(|state| (issuer.clone(), state)));
        assert_eq!(
            live.authority().authorize(&chain, &request, NOW),
            Err(refusal),
            "{issuer:?} as {standing:?}"
        );
    }
    Ok(())
}

#[test]
fn a_chain_outside_the_configured_root_is_refused() -> TestOutcome {
    let parties = Parties::new()?;
    let request = parties.request(RELAY, ENQUEUE)?;
    let chain = parties.chain(&request.scope, GRANT_EXPIRY)?;

    let mut other_deployment = parties.live()?;
    other_deployment.deployment = name("selo-staging")?;
    let mut other_root = parties.live()?;
    other_root.root_issuer = parties.stranger.clone();
    let mut narrower_root = parties.live()?;
    narrower_root.root_scopes = BTreeSet::from([parties.request(WITNESS, SUBMIT_EVENT)?.scope]);
    let mut shorter_root = parties.live()?;
    shorter_root.root_expires_at = AuthorityTime(31);

    for (live, refusal) in [
        (other_deployment, GrantRefusal::WrongDeployment),
        (other_root, GrantRefusal::Link),
        (narrower_root, GrantRefusal::ScopeExpanded),
        (shorter_root, GrantRefusal::ExpiryExpanded),
    ] {
        assert_eq!(
            live.authority().authorize(&chain, &request, NOW),
            Err(refusal)
        );
    }
    Ok(())
}

#[test]
fn a_request_for_another_deployment_is_refused() -> TestOutcome {
    let parties = Parties::new()?;
    let mut request = parties.request(RELAY, ENQUEUE)?;
    let chain = parties.chain(&request.scope, GRANT_EXPIRY)?;
    request.deployment = name("selo-staging")?;

    assert_eq!(
        parties.live()?.authority().authorize(&chain, &request, NOW),
        Err(GrantRefusal::WrongDeployment)
    );
    Ok(())
}

#[test]
fn the_root_decides_how_many_grants_a_chain_may_hold() -> TestOutcome {
    let parties = Parties::new()?;
    let brokered = parties.request(RELAY, ENQUEUE)?;
    let direct = parties.direct_request()?;

    for (depth, brokered_outcome, direct_outcome) in [
        (
            DelegationDepth::Exactly(TWO),
            Ok(()),
            Err(GrantRefusal::WrongDepth),
        ),
        (
            DelegationDepth::Exactly(ONE),
            Err(GrantRefusal::WrongDepth),
            Ok(()),
        ),
        (
            DelegationDepth::UpTo(ONE),
            Err(GrantRefusal::WrongDepth),
            Ok(()),
        ),
        (DelegationDepth::UpTo(TWO), Ok(()), Ok(())),
    ] {
        let mut live = parties.live()?;
        live.depth = depth;
        let authority = live.authority();
        assert_eq!(
            authority.authorize(
                &parties.chain(&brokered.scope, GRANT_EXPIRY)?,
                &brokered,
                NOW
            ),
            brokered_outcome,
            "two grants under {depth:?}"
        );
        assert_eq!(
            authority.authorize(&parties.direct_chain(&direct.scope)?, &direct, NOW),
            direct_outcome,
            "one grant under {depth:?}"
        );
    }
    Ok(())
}

#[test]
fn a_chain_issued_to_or_by_another_principal_is_refused() -> TestOutcome {
    let parties = Parties::new()?;
    let request = parties.request(RELAY, ENQUEUE)?;
    let chain = parties.chain(&request.scope, GRANT_EXPIRY)?;
    let authority = parties.live()?.authority();

    let mut other_issuer = request.clone();
    other_issuer.grant_issuer = parties.controller.clone();
    assert_eq!(
        authority.authorize(&chain, &other_issuer, NOW),
        Err(GrantRefusal::Link)
    );

    let mut other_revision = request.clone();
    other_revision.authority_revision = BROKER_REVISION + 1;
    assert_eq!(
        authority.authorize(&chain, &other_revision, NOW),
        Err(GrantRefusal::Link)
    );

    let mut other_caller = request;
    other_caller.caller.principal = parties.stranger.clone();
    assert_eq!(
        authority.authorize(&chain, &other_caller, NOW),
        Err(GrantRefusal::WrongCaller)
    );
    Ok(())
}

#[test]
fn an_inbound_request_is_admitted_only_under_a_grant_for_its_exact_operation() -> TestOutcome {
    let parties = Parties::new()?;
    let mesh = gateway_mesh(NOW, Some(parties.live()?))?;
    let enqueue = parties.request(RELAY, ENQUEUE)?;
    let submit_event = parties.request(WITNESS, SUBMIT_EVENT)?;

    assert_eq!(
        mesh.authorize_inbound(
            &fresh_claims(&enqueue, parties.chain(&enqueue.scope, GRANT_EXPIRY)?),
            &enqueue
        ),
        Ok(())
    );
    assert_eq!(
        mesh.authorize_inbound(
            &fresh_claims(&submit_event, parties.chain(&enqueue.scope, GRANT_EXPIRY)?),
            &submit_event
        ),
        Err(AuthorizationDenial::Forbidden)
    );
    Ok(())
}

#[test]
fn an_expired_grant_inside_a_fresh_envelope_is_refused_inbound() -> TestOutcome {
    let parties = Parties::new()?;
    let request = parties.request(RELAY, ENQUEUE)?;
    let leaf_expiry = AuthorityTime(12);

    for (now, outcome) in [
        (AuthorityTime(11), Ok(())),
        (leaf_expiry, Err(AuthorizationDenial::Forbidden)),
        (AuthorityTime(13), Err(AuthorizationDenial::Forbidden)),
    ] {
        let mesh = gateway_mesh(now, Some(parties.live()?))?;
        let claims = fresh_claims(&request, parties.chain(&request.scope, leaf_expiry)?);
        assert!(now < claims.expires_at, "the envelope itself is fresh");
        assert_eq!(
            mesh.authorize_inbound(&claims, &request),
            outcome,
            "{now:?}"
        );
    }
    Ok(())
}

#[test]
fn a_revoked_or_rotated_issuer_refuses_an_inbound_request() -> TestOutcome {
    let parties = Parties::new()?;
    let request = parties.request(RELAY, ENQUEUE)?;
    let mut broker_revoked = parties.live()?;
    broker_revoked
        .issuers
        .insert(parties.broker.clone(), IssuerAuthority::Revoked);
    let mut controller_rotated = parties.live()?;
    controller_rotated.issuers.insert(
        parties.controller.clone(),
        IssuerAuthority::Active {
            revision: CONTROLLER_REVISION + 1,
        },
    );

    for (delegation, outcome) in [
        (Some(parties.live()?), Ok(())),
        (Some(broker_revoked), Err(AuthorizationDenial::Forbidden)),
        (
            Some(controller_rotated),
            Err(AuthorizationDenial::Forbidden),
        ),
        (None, Err(AuthorizationDenial::Forbidden)),
    ] {
        let mesh = gateway_mesh(NOW, delegation)?;
        let claims = fresh_claims(&request, parties.chain(&request.scope, GRANT_EXPIRY)?);
        assert_eq!(mesh.authorize_inbound(&claims, &request), outcome);
    }
    Ok(())
}

#[test]
fn a_gateway_relays_only_what_the_delegation_permits_right_now() -> TestOutcome {
    let parties = Parties::new()?;
    let enqueue = parties.request(RELAY, ENQUEUE)?;
    let submit_event = parties.request(WITNESS, SUBMIT_EVENT)?;
    let mut broker_revoked = parties.live()?;
    broker_revoked
        .issuers
        .insert(parties.broker.clone(), IssuerAuthority::Revoked);

    for (now, delegation, request, outcome) in [
        (NOW, Some(parties.live()?), &enqueue, Ok(())),
        (
            NOW,
            Some(parties.live()?),
            &submit_event,
            Err(ForwardingRefusal::PolicyDenied),
        ),
        (
            AuthorityTime(12),
            Some(parties.live()?),
            &enqueue,
            Err(ForwardingRefusal::PolicyDenied),
        ),
        (
            NOW,
            Some(broker_revoked),
            &enqueue,
            Err(ForwardingRefusal::PolicyDenied),
        ),
        (NOW, None, &enqueue, Err(ForwardingRefusal::PolicyDenied)),
    ] {
        let mesh = gateway_mesh(now, delegation)?;
        let relayed = relayed_through(&mesh, request)?;
        let claims = fresh_claims(&relayed, parties.chain(&enqueue.scope, AuthorityTime(12))?);
        assert_eq!(
            mesh.authorize_forwarding(&claims, &relayed),
            outcome,
            "{now:?}"
        );
    }
    Ok(())
}
