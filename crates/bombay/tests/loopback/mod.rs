//! A loopback Selo deployment: one listening gateway, nodes that connect to it over real
//! mTLS, one verified key directory they all read, and the delegation its hosts issue.

pub(crate) mod sealing;
mod tls;

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use bombay::ports::identity::{
    AuthorityTime, AuthorizationDenial, AuthorizationRefusal, CallerSession, DelegationDepth,
    DelegationGrant, DelegationRoot, DeploymentId, DiscoveryEpoch, EvidenceClaims,
    ForwardingRefusal, GrantParent, HostedActor, HostingGrant, IdentityNameError, IssuerAuthority,
    NodeAid, Operation, OperationPermission, PrincipalAid, ProtocolName, RequestBinding,
    RequestScope, TopicAuthorityRequest, TopicName, VerificationEpoch,
};
use bombay::remote::{Network, OwnedResponderAuthority};
use selo_bombay::{
    DEVICE_MAILBOX_PROTOCOL, DelegationAuthority, DelegationSource,
    HIGH_ASSURANCE_MESH_WIRE_LIMITS, MeshAuthority, REGISTRAR_PROTOCOL, SeloIdentityError,
    SeloMeshConfig, SeloMeshIdentity, SeloTopic, SignedDelegationGrant, VerifiedKelDirectory,
    WATCHER_PROTOCOL, WITNESS_PROTOCOL, bootstrap_infra_node_aid, device_mesh_node,
    infra_mesh_node,
};
use selo_core::{
    ControllerAid, DeviceNodeAid, InceptionConfig, InfraNodeAid, KeyAlgorithm, KeyTransferability,
    SecretSeed, SoftwareCustody, SoftwareKeyPair, delegate_incept, incept, interact,
};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier};

use self::tls::{LoopbackTls, free_port};

pub(crate) type Fallible<T> = Result<T, Box<dyn std::error::Error>>;
pub(crate) type TestOutcome = Fallible<()>;

/// Mesh identity of an infrastructure node of the loopback deployment.
pub(crate) type InfraMesh = LoopbackMesh<SoftwareKeyPair>;
/// Mesh identity of an edge device of the loopback deployment.
pub(crate) type DeviceMesh = LoopbackMesh<SoftwareCustody>;
type LoopbackMesh<Signer> =
    SeloMeshIdentity<Signer, Arc<VerifiedKelDirectory>, HostIssuedGrants, DeploymentAuthority>;

/// How long a caller waits for one reply.
pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) const GATEWAY_SEED: u8 = 0xD4;
pub(crate) const HOST_SEED: u8 = 0xD5;
pub(crate) const WATCHER_SEED: u8 = 0xD6;
pub(crate) const PUSH_SEED: u8 = 0xD7;
pub(crate) const UNGRANTED_SEED: u8 = 0xD8;
const CONTROLLER_SEED: u8 = 0x61;
pub(crate) const PHONE_SEED: u8 = 0x62;
pub(crate) const LAPTOP_SEED: u8 = 0x63;
const TLS_SEED: u8 = 0x49;

const DEPLOYMENT: &str = "selo-loopback";
const TENANT: &str = "selo-tenant";
const NOW: AuthorityTime = AuthorityTime(10);
const GRANT_EXPIRY: AuthorityTime = AuthorityTime(1_000);
const HOST_REVISION: u64 = 0;
const GRANT_ID: &str = "EGZpeHR1cmUtcGFyZW50AAAAAAAAAAAAAAAAAAAAAAAA";
const TOPIC_GATE_PREFIX: &str = "topic-sub-";
const TOPIC_GATE_OPERATIONS: &[&str] = &["subscribe"];
const PROOF_TTL: NonZeroU64 = match NonZeroU64::new(60) {
    Some(ticks) => ticks,
    None => unreachable!(),
};
const DISCOVERY_TTL_MILLIS: NonZeroU64 = match NonZeroU64::new(30_000) {
    Some(millis) => millis,
    None => unreachable!(),
};

/// Operations the deployment's hosts delegate on each Selo protocol.
const DELEGATED_OPERATIONS: [(&str, &[&str]); 4] = [
    (WITNESS_PROTOCOL, &["submit_event", "query_kel_range"]),
    (REGISTRAR_PROTOCOL, &["claim_handle", "resolve_handle"]),
    (
        DEVICE_MAILBOX_PROTOCOL,
        &["enqueue", "fetch_batch", "ack_up_to"],
    ),
    (WATCHER_PROTOCOL, &["observe", "duplicity_standing"]),
];

pub(crate) fn name<N: TryFrom<Box<str>, Error = IdentityNameError>>(value: &str) -> Fallible<N> {
    N::try_from(Box::from(value)).map_err(|err| format!("invalid name {value}: {err:?}").into())
}

fn infra_key(seed_byte: u8) -> Fallible<SoftwareKeyPair> {
    let mut seed = [seed_byte; 32];
    Ok(SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        SecretSeed::from_bytes(&mut seed)?,
    )?)
}

fn custody(seed_byte: u8) -> Fallible<SoftwareCustody> {
    let mut seed = [seed_byte; 32];
    Ok(SoftwareCustody::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut seed)?,
    )?)
}

fn infra_aid(seed_byte: u8) -> Fallible<InfraNodeAid> {
    Ok(bootstrap_infra_node_aid(&infra_key(seed_byte)?)?)
}

/// Mesh node of the infrastructure key derived from `seed_byte`.
pub(crate) fn infra_node(seed_byte: u8) -> Fallible<NodeAid> {
    Ok(infra_mesh_node(&infra_aid(seed_byte)?)?)
}

/// The scopes `requested`'s protocol delegates, on the actor `requested` names.
fn delegated_scopes(requested: &RequestScope) -> Option<BTreeSet<RequestScope>> {
    let protocol = requested.protocol.as_str();
    let operations = DELEGATED_OPERATIONS
        .iter()
        .find(|(delegated, _operations)| *delegated == protocol)
        .map(|(_delegated, operations)| *operations)
        .or_else(|| {
            protocol
                .starts_with(TOPIC_GATE_PREFIX)
                .then_some(TOPIC_GATE_OPERATIONS)
        })?;
    operations
        .iter()
        .map(|operation| {
            name(operation).map(|name| RequestScope {
                operation: Operation {
                    name,
                    permission: OperationPermission::Send,
                },
                ..requested.clone()
            })
        })
        .collect::<Fallible<BTreeSet<RequestScope>>>()
        .ok()
}

/// The deployment's live policy: its hosts are the only roots of delegation, each over the
/// fixed operations of the protocol it serves, and every session it is asked about is live.
///
/// Requests, relays, topic handles, and subscriber sessions are all admitted here, so each
/// refusal a test observes comes from `SeloMeshIdentity` itself.
pub(crate) struct DeploymentAuthority {
    deployment: DeploymentId,
    hosts: BTreeSet<PrincipalAid>,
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
                controller_revision: HOST_REVISION,
                expires_at: GRANT_EXPIRY,
            },
            controller: IssuerAuthority::Active {
                revision: HOST_REVISION,
            },
            authoritative_epoch: None,
        })
    }

    fn delegation_authority(&self, request: &RequestBinding) -> Option<DelegationAuthority> {
        let host = self.hosts.get(&request.scope.actor.controller)?;
        Some(DelegationAuthority {
            root: DelegationRoot {
                deployment: self.deployment.clone(),
                issuer: host.clone(),
                expires_at: GRANT_EXPIRY,
                depth: DelegationDepth::Exactly(NonZeroUsize::MIN),
                scopes: delegated_scopes(&request.scope)?,
            },
            issuers: BTreeMap::from([(
                host.clone(),
                IssuerAuthority::Active {
                    revision: HOST_REVISION,
                },
            )]),
        })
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

    fn authorize_topic(
        &self,
        _request: &TopicAuthorityRequest,
    ) -> Result<(), AuthorizationRefusal> {
        Ok(())
    }

    fn authorize_topic_subscribe(
        &self,
        _subscriber: &CallerSession,
        _topic: &TopicName,
    ) -> Result<(), AuthorizationDenial> {
        Ok(())
    }
}

/// Which operation the grants a caller presents are issued for.
#[derive(Clone, Copy)]
pub(crate) enum GrantedOperation {
    /// The operation each request names.
    Requested,
    /// This operation, whatever the request names.
    Only(&'static str),
}

/// Grants a caller obtained from the host of the actor it calls, signed with that host's
/// key.
pub(crate) struct HostIssuedGrants {
    host_keys: BTreeMap<PrincipalAid, SoftwareKeyPair>,
    publisher: PrincipalAid,
    operation: GrantedOperation,
}

impl HostIssuedGrants {
    fn granted_scope(&self, requested: &RequestScope) -> Result<RequestScope, SeloIdentityError> {
        let GrantedOperation::Only(operation) = self.operation else {
            return Ok(requested.clone());
        };
        let name = name(operation).map_err(|source| SeloIdentityError::DelegationUnavailable {
            reason: source.to_string(),
        })?;
        Ok(RequestScope {
            operation: Operation {
                name,
                permission: requested.operation.permission,
            },
            ..requested.clone()
        })
    }
}

impl DelegationSource for HostIssuedGrants {
    fn delegation_for(
        &self,
        binding: &RequestBinding,
    ) -> Result<Vec<SignedDelegationGrant>, SeloIdentityError> {
        let host = &binding.scope.actor.controller;
        let host_key =
            self.host_keys
                .get(host)
                .ok_or_else(|| SeloIdentityError::DelegationUnavailable {
                    reason: format!("{host:?} issues no grants in this deployment"),
                })?;
        let grant = DelegationGrant {
            id: GRANT_ID
                .parse()
                .map_err(|_malformed| SeloIdentityError::InvalidIdentifier)?,
            deployment: binding.deployment.clone(),
            parent: GrantParent::Root,
            issuer: host.clone(),
            subject: binding.caller.principal.clone(),
            issuer_revision: binding.authority_revision,
            expires_at: GRANT_EXPIRY,
            scopes: BTreeSet::from([self.granted_scope(&binding.scope)?]),
        };
        Ok(vec![SignedDelegationGrant::sign(grant, host_key, None)?])
    }

    fn grant_issuer(&self, target: &NodeAid, _protocol: &ProtocolName) -> Option<PrincipalAid> {
        Some(PrincipalAid::from(target.clone()))
    }

    fn authority_revision(&self, _target: &NodeAid, _protocol: &ProtocolName) -> Option<u64> {
        Some(HOST_REVISION)
    }

    fn topic_grant_issuer(&self, _topic: &TopicName) -> Option<PrincipalAid> {
        Some(self.publisher.clone())
    }

    fn topic_authority_revision(&self, _topic: &TopicName) -> Option<u64> {
        Some(HOST_REVISION)
    }
}

/// Whether a node accepts the deployment's connections or makes one.
#[derive(Clone, Copy)]
pub(crate) enum Placement {
    /// The node every other node connects to.
    Listening,
    /// A node that connects to the listener.
    Connecting,
}

/// One controller with two of its devices, each device a delegated identifier the controller
/// anchored.
struct Household {
    controller: ControllerAid,
    controller_kel: VerifiedKel,
    phone: DeviceNodeAid,
    laptop: DeviceNodeAid,
}

/// The controller's log followed by each device's delegated inception, in the order a
/// directory registers them.
struct HouseholdLogs {
    household: Household,
    controller_stream: Vec<u8>,
    device_streams: [Vec<u8>; 2],
}

fn household_logs() -> Fallible<HouseholdLogs> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let controller_custody = custody(CONTROLLER_SEED)?;
    let mut controller = incept(
        &controller_custody,
        &InceptionConfig::from_custody(&controller_custody)?,
    )?;
    let inception = verifier.verify_kel_stream(controller.inception_frame.as_bytes())?;

    let phone_custody = custody(PHONE_SEED)?;
    let phone = delegate_incept(
        controller.aid.clone(),
        &phone_custody,
        &InceptionConfig::from_custody(&phone_custody)?,
    )?;
    let laptop_custody = custody(LAPTOP_SEED)?;
    let laptop = delegate_incept(
        controller.aid.clone(),
        &laptop_custody,
        &InceptionConfig::from_custody(&laptop_custody)?,
    )?;
    let anchor = interact(
        &mut controller.controller,
        &controller_custody,
        &inception,
        vec![phone.anchor_seal.clone(), laptop.anchor_seal.clone()],
    )?;
    let controller_stream = [
        controller.inception_frame.as_bytes(),
        anchor.interaction_frame.as_bytes(),
    ]
    .concat();

    Ok(HouseholdLogs {
        household: Household {
            controller: controller.aid,
            controller_kel: verifier.verify_kel_stream(&controller_stream)?,
            phone: phone.aid,
            laptop: laptop.aid,
        },
        controller_stream,
        device_streams: [
            phone.inception_frame.as_bytes().to_vec(),
            laptop.inception_frame.as_bytes().to_vec(),
        ],
    })
}

/// Everything the nodes of one loopback deployment agree on.
pub(crate) struct Deployment {
    tls: LoopbackTls,
    port: u16,
    trusted: BTreeSet<InfraNodeAid>,
    directory: Arc<VerifiedKelDirectory>,
    household: Household,
}

impl Deployment {
    /// Trust the gateway, host, watcher, push, and ungranted infrastructure nodes, register
    /// the household, and grant the push node alone the relay wake topic.
    pub(crate) fn establish() -> Fallible<Self> {
        let trusted = [
            GATEWAY_SEED,
            HOST_SEED,
            WATCHER_SEED,
            PUSH_SEED,
            UNGRANTED_SEED,
        ]
        .into_iter()
        .map(infra_aid)
        .collect::<Fallible<BTreeSet<InfraNodeAid>>>()?;
        let mut directory = VerifiedKelDirectory::new(
            Verifier::new(VerificationPolicy::standard()),
            trusted.clone(),
            VerificationEpoch(1),
            NOW,
        );
        let logs = household_logs()?;
        let _controller = directory.register_kel(&logs.controller_stream)?;
        for device_stream in &logs.device_streams {
            let _device =
                directory.register_delegated_kel(device_stream, &logs.household.controller_kel)?;
        }
        directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, infra_aid(PUSH_SEED)?);
        Ok(Self {
            tls: LoopbackTls::issue(TLS_SEED)?,
            port: free_port()?,
            trusted,
            directory: Arc::new(directory),
            household: logs.household,
        })
    }

    /// The controller both devices belong to.
    pub(crate) const fn controller(&self) -> &ControllerAid {
        &self.household.controller
    }

    /// The controller's verified log, as a recipient holds it to check a sender's signature.
    pub(crate) const fn controller_kel(&self) -> &VerifiedKel {
        &self.household.controller_kel
    }

    /// Custody of the controller's signing keys.
    pub(crate) fn controller_custody() -> Fallible<SoftwareCustody> {
        custody(CONTROLLER_SEED)
    }

    /// The controller's phone.
    pub(crate) const fn phone(&self) -> &DeviceNodeAid {
        &self.household.phone
    }

    /// The controller's laptop.
    pub(crate) const fn laptop(&self) -> &DeviceNodeAid {
        &self.household.laptop
    }

    fn network(&self, placement: Placement) -> Network {
        match placement {
            Placement::Listening => self.tls.listening(self.port),
            Placement::Connecting => self.tls.connecting(self.port),
        }
    }

    fn config(&self, placement: Placement) -> Fallible<SeloMeshConfig> {
        Ok(SeloMeshConfig {
            deployment: name(DEPLOYMENT)?,
            tenant: name(TENANT)?,
            network: self.network(placement),
            discovery_epoch: DiscoveryEpoch::Volatile,
            discovery_ttl_millis: DISCOVERY_TTL_MILLIS,
            proof_ttl_ticks: PROOF_TTL,
            wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
        })
    }

    fn authority() -> Fallible<DeploymentAuthority> {
        Ok(DeploymentAuthority {
            deployment: name(DEPLOYMENT)?,
            hosts: [GATEWAY_SEED, HOST_SEED]
                .into_iter()
                .map(|seed| infra_node(seed).map(PrincipalAid::from))
                .collect::<Fallible<BTreeSet<PrincipalAid>>>()?,
        })
    }

    fn grants(operation: GrantedOperation) -> Fallible<HostIssuedGrants> {
        Ok(HostIssuedGrants {
            host_keys: [GATEWAY_SEED, HOST_SEED]
                .into_iter()
                .map(|seed| Ok((PrincipalAid::from(infra_node(seed)?), infra_key(seed)?)))
                .collect::<Fallible<BTreeMap<PrincipalAid, SoftwareKeyPair>>>()?,
            publisher: PrincipalAid::from(infra_node(HOST_SEED)?),
            operation,
        })
    }

    /// Mesh identity of the infrastructure node keyed by `seed_byte`, presenting grants for
    /// `operation` on every call it makes.
    pub(crate) fn infra_mesh(
        &self,
        seed_byte: u8,
        placement: Placement,
        operation: GrantedOperation,
    ) -> Fallible<InfraMesh> {
        Ok(SeloMeshIdentity::bootstrap_infra(
            infra_key(seed_byte)?,
            Arc::clone(&self.directory),
            Self::grants(operation)?,
            Self::authority()?,
            self.config(placement)?,
            &self.trusted,
        )?)
    }

    /// Mesh identity of the device `device`, signing with the custody derived from
    /// `seed_byte` at the first key of its delegated inception.
    pub(crate) fn device_mesh(
        &self,
        device: &DeviceNodeAid,
        seed_byte: u8,
    ) -> Fallible<DeviceMesh> {
        Ok(SeloMeshIdentity::new(
            device_mesh_node(device)?,
            custody(seed_byte)?,
            Some(0),
            Arc::clone(&self.directory),
            Self::grants(GrantedOperation::Requested)?,
            Self::authority()?,
            self.config(Placement::Connecting)?,
        )?)
    }
}
