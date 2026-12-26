//! Loopback mTLS deployment fixtures for `selo-node` integration campaigns.

pub(crate) mod tls;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use bombay::ports::identity::{
    AuthorityTime, AuthorizationDenial, AuthorizationRefusal, CallerSession, DelegationDepth,
    DelegationGrant, DelegationRoot, DeploymentId, DiscoveryEpoch, EvidenceClaims,
    ForwardingRefusal, GrantParent, HostedActor, HostingGrant, IdentityNameError, IssuerAuthority,
    NodeAid, Operation, OperationPermission, PrincipalAid, ProtocolName, RequestBinding,
    RequestScope, TopicAuthorityRequest, TopicName, TopicPublicationBinding, VerificationEpoch,
};
use bombay::remote::{Network, OwnedResponderAuthority};
use selo_bombay::{
    DEVICE_MAILBOX_PROTOCOL, DelegationAuthority, DelegationSource,
    HIGH_ASSURANCE_MESH_WIRE_LIMITS, MeshAuthority, OAUTH_GRANT_PROTOCOL, REGISTRAR_PROTOCOL,
    SeloIdentityError, SeloMeshConfig, SeloMeshIdentity, SeloTopic, SignedDelegationGrant,
    TEL_REGISTRY_PROTOCOL, TopicPublicationGrant, VerifiedKelDirectory, WATCHER_PROTOCOL,
    WITNESS_PROTOCOL, bootstrap_infra_node_aid, device_mesh_node, infra_mesh_node,
};
use selo_core::{
    ControllerAid, DeviceNodeAid, InceptionConfig, InfraNodeAid, KeyAlgorithm, KeyTransferability,
    SecretSeed, SoftwareCustody, SoftwareKeyPair, delegate_incept, incept, interact,
};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier};

use self::tls::{LoopbackTls, free_port};

pub(crate) type Fallible<T> = Result<T, Box<dyn Error>>;
pub(crate) type TestOutcome = Fallible<()>;

pub(crate) type InfraMesh =
    SeloMeshIdentity<SoftwareKeyPair, Arc<VerifiedKelDirectory>, HubGrants, HubAuthority>;
pub(crate) type DeviceMesh =
    SeloMeshIdentity<SoftwareCustody, Arc<VerifiedKelDirectory>, HubGrants, HubAuthority>;

pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) const HUB_SEED: u8 = 0xE1;
pub(crate) const GATEWAY_SEED: u8 = 0xE2;
pub(crate) const PUSH_SEED: u8 = 0xE3;
pub(crate) const WITNESS_2_SEED: u8 = 0xE4;
pub(crate) const WITNESS_3_SEED: u8 = 0xE5;
pub(crate) const CONTROLLER_SEED: u8 = 0x71;
pub(crate) const PHONE_SEED: u8 = 0x72;
pub(crate) const LAPTOP_SEED: u8 = 0x73;
const TLS_SEED: u8 = 0x51;

const DEPLOYMENT: &str = "selo-node-loopback";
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

const DELEGATED_OPERATIONS: [(&str, &[&str]); 6] = [
    (
        WITNESS_PROTOCOL,
        &["submit", "query_kel_range", "query_receipt_range"],
    ),
    (
        REGISTRAR_PROTOCOL,
        &[
            "claim_handle",
            "publish_directory",
            "resolve_handle",
            "resolve_trusted_senders",
            "device_standing",
        ],
    ),
    (
        DEVICE_MAILBOX_PROTOCOL,
        &["enqueue", "fetch_batch", "ack_up_to"],
    ),
    (WATCHER_PROTOCOL, &["query_standing"]),
    (
        TEL_REGISTRY_PROTOCOL,
        &["submit_tel_frame", "query_tel_status"],
    ),
    (OAUTH_GRANT_PROTOCOL, &["stage_par", "consume_par"]),
];

pub(crate) fn name<N: TryFrom<Box<str>, Error = IdentityNameError>>(value: &str) -> Fallible<N> {
    N::try_from(Box::from(value)).map_err(|err| format!("invalid name {value}: {err:?}").into())
}

pub(crate) fn infra_key(seed_byte: u8) -> Fallible<SoftwareKeyPair> {
    let mut seed = [seed_byte; 32];
    Ok(SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        SecretSeed::from_bytes(&mut seed)?,
    )?)
}

pub(crate) fn custody(seed_byte: u8) -> Fallible<SoftwareCustody> {
    let mut seed = [seed_byte; 32];
    Ok(SoftwareCustody::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut seed)?,
    )?)
}

pub(crate) fn infra_aid(seed_byte: u8) -> Fallible<InfraNodeAid> {
    Ok(bootstrap_infra_node_aid(&infra_key(seed_byte)?)?)
}

pub(crate) fn infra_node(seed_byte: u8) -> Fallible<NodeAid> {
    Ok(infra_mesh_node(&infra_aid(seed_byte)?)?)
}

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

pub(crate) struct HubAuthority {
    deployment: DeploymentId,
    hosts: BTreeSet<PrincipalAid>,
}

impl MeshAuthority for HubAuthority {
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

    fn authorize_inbound_publication(
        &self,
        _claims: &EvidenceClaims,
        _binding: &TopicPublicationBinding,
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

pub(crate) struct HubGrants {
    host_keys: BTreeMap<PrincipalAid, SoftwareKeyPair>,
    publisher: PrincipalAid,
}

impl DelegationSource for HubGrants {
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
            scopes: BTreeSet::from([binding.scope.clone()]),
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

#[allow(
    dead_code,
    reason = "shared across single-hub and multi-witness integration test binaries"
)]
#[derive(Clone, Copy)]
pub(crate) enum MeshPlacement {
    Listening,
    Peer,
    Connecting,
}

pub(crate) struct MeshHousehold {
    pub(crate) controller: ControllerAid,
    pub(crate) controller_kel: VerifiedKel,
    pub(crate) phone: DeviceNodeAid,
    pub(crate) laptop: DeviceNodeAid,
    pub(crate) controller_inception: selo_core::CesrFrame,
    pub(crate) controller_anchor: selo_core::CesrFrame,
}

fn establish_household() -> Fallible<(MeshHousehold, Vec<u8>, [Vec<u8>; 2])> {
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
    let household = MeshHousehold {
        controller: controller.aid,
        controller_kel: verifier.verify_kel_stream(&controller_stream)?,
        phone: phone.aid,
        laptop: laptop.aid,
        controller_inception: controller.inception_frame,
        controller_anchor: anchor.interaction_frame,
    };
    Ok((
        household,
        controller_stream,
        [
            phone.inception_frame.as_bytes().to_vec(),
            laptop.inception_frame.as_bytes().to_vec(),
        ],
    ))
}

pub(crate) struct LoopbackDeployment {
    tls: LoopbackTls,
    port: u16,
    trusted: BTreeSet<InfraNodeAid>,
    directory: Arc<VerifiedKelDirectory>,
    household: MeshHousehold,
}

impl LoopbackDeployment {
    pub(crate) fn establish() -> Fallible<Self> {
        let trusted = [
            HUB_SEED,
            GATEWAY_SEED,
            PUSH_SEED,
            WITNESS_2_SEED,
            WITNESS_3_SEED,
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
        let (household, controller_stream, device_streams) = establish_household()?;
        let _controller = directory.register_kel(&controller_stream)?;
        for stream in &device_streams {
            let _device = directory.register_delegated_kel(stream, &household.controller_kel)?;
        }
        for topic in [
            SeloTopic::RelayWakeSignal,
            SeloTopic::RegistrarCut,
            SeloTopic::TelRevoked,
        ] {
            directory.grant_topic_subscriber(topic, infra_aid(PUSH_SEED)?);
        }
        for hub_seed in [HUB_SEED, WITNESS_2_SEED, WITNESS_3_SEED] {
            let hub_node = infra_node(hub_seed)?;
            let hub_principal = PrincipalAid::from(hub_node.clone());
            for topic in [
                SeloTopic::RelayWakeSignal,
                SeloTopic::WitnessReceipted,
                SeloTopic::RegistrarCut,
                SeloTopic::TelRevoked,
            ] {
                directory.grant_topic_authority(TopicPublicationGrant {
                    deployment: name(DEPLOYMENT)?,
                    tenant: name(TENANT)?,
                    topic: TopicName::try_from(topic)?,
                    publisher_node: hub_node.clone(),
                    principal: hub_principal.clone(),
                    controller: hub_principal.clone(),
                    grant_issuer: hub_principal.clone(),
                    authority_revision: HOST_REVISION,
                    expires_at: GRANT_EXPIRY,
                });
            }
        }
        Ok(Self {
            tls: LoopbackTls::issue(TLS_SEED)?,
            port: free_port()?,
            trusted,
            directory: Arc::new(directory),
            household,
        })
    }

    pub(crate) const fn household(&self) -> &MeshHousehold {
        &self.household
    }

    pub(crate) fn controller_custody() -> Fallible<SoftwareCustody> {
        custody(CONTROLLER_SEED)
    }

    fn network(&self, placement: MeshPlacement) -> Network {
        match placement {
            MeshPlacement::Listening => self.tls.listening(self.port),
            MeshPlacement::Peer => self.tls.peer(self.port),
            MeshPlacement::Connecting => self.tls.connecting(self.port),
        }
    }

    fn config(&self, placement: MeshPlacement) -> Fallible<SeloMeshConfig> {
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

    fn authority() -> Fallible<HubAuthority> {
        Ok(HubAuthority {
            deployment: name(DEPLOYMENT)?,
            hosts: [HUB_SEED, GATEWAY_SEED, WITNESS_2_SEED, WITNESS_3_SEED]
                .into_iter()
                .map(|seed| infra_node(seed).map(PrincipalAid::from))
                .collect::<Fallible<BTreeSet<PrincipalAid>>>()?,
        })
    }

    fn grants() -> Fallible<HubGrants> {
        Ok(HubGrants {
            host_keys: [HUB_SEED, GATEWAY_SEED, WITNESS_2_SEED, WITNESS_3_SEED]
                .into_iter()
                .map(|seed| Ok((PrincipalAid::from(infra_node(seed)?), infra_key(seed)?)))
                .collect::<Fallible<BTreeMap<PrincipalAid, SoftwareKeyPair>>>()?,
            publisher: PrincipalAid::from(infra_node(HUB_SEED)?),
        })
    }

    pub(crate) fn infra_mesh(
        &self,
        seed_byte: u8,
        placement: MeshPlacement,
    ) -> Fallible<InfraMesh> {
        Ok(SeloMeshIdentity::bootstrap_infra(
            infra_key(seed_byte)?,
            Arc::clone(&self.directory),
            Self::grants()?,
            Self::authority()?,
            self.config(placement)?,
            &self.trusted,
        )?)
    }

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
            Self::grants()?,
            Self::authority()?,
            self.config(MeshPlacement::Connecting)?,
        )?)
    }
}
