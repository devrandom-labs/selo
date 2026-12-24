//! Comprehensive Gate 3 conformance, security, and `MeshIdentity` tests for `selo-bombay`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bombay::ports::identity::{
    ActorHost, AdvertisedProtocol, AdvertisementEndpoint, AdvertisementLimits,
    AdvertisementRouteInput, AdvertisementVersion, AdvertisementWithdrawal, AuthoritySnapshot,
    AuthorityTime, AuthorizationDenial, AuthorizationPolicy, AuthorizationRefusal, CallerAuthority,
    CallerSession, DelegationChain, DelegationDepth, DelegationGrant, DelegationLimits,
    DelegationRoot, DeploymentId, DeploymentMode, DiscoveryEpoch, EvidenceClaims,
    ForwardingProvenance, ForwardingRefusal, ForwardingSupport, GrantId, GrantParent, GrantRefusal,
    HostedActor, HostingGrant, Identity, IdentityAssurance, IdentityNameError, IdentityPort,
    InvalidEvidence, IssuerAuthority, NodeAdvertisement, NodeAdvertisementInput, NodeAid,
    Operation, OperationPermission, PrincipalAid, ProofEvidence, ProofSubject, ProtectionInput,
    RequestBinding, RequestScope, ScopedActorId, TopicAuthorityRequest, TopicContract, TopicName,
    TopicOperation, TopicPublicationBinding, TopicPublisherId, VerificationContext,
    VerificationEpoch, VerificationFailure, VerificationInput,
};
use bombay::remote::{
    ConnectionEndpoints, CredentialSource, HIGH_ASSURANCE_MESH_WIRE_LIMITS, MeshIdentity, Network,
    OwnedResponderAuthority, json,
};
use bombay::testing::conformance::identity::{
    AuthorityChange, GrantScenario, IdentityEndpoint, IdentityFixture, IdentityRole,
    IdentityTranscript, VerificationChange, run_identity_conformance,
};
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::{IndexMode, IndexedSigCode};
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{SignatureCode, VerKeyCode};
use cesr::core::primitives::Siger;
use cesr::crypto::{Ed25519, KeyPair, Secp256k1};
use keri_events::{BasicPrefix, Identifier, SigningThreshold};
use p256::ecdsa::Signature as P256Signature;
use selo_bombay::{
    DelegationAuthority, DelegationSource, InfraTrustStatus, KeyDirectory, KeyLookupError,
    MAX_PROOF_ENVELOPE_BYTES, MAX_PROTECTED_BYTES, MeshAuthority, ProofEnvelope, ProofEnvelopeBody,
    ProofSignature, ResolvedKeyAuthority, SeloIdentityError, SeloIdentityProvider, SeloMeshConfig,
    SeloMeshIdentity, SignedDelegationGrant, StaticDelegationSource, TopicAuthorityStatus,
    TopicPublicationGrant, VerifiedKelDirectory, WireLimit, bootstrap_infra_node_aid,
    controller_mesh_principal, decode_proof_envelope, encode_proof_envelope, infra_mesh_node,
    infra_node_aid, proof_signing_transcript, verify_deployment_roots,
};
use selo_core::{
    ControllerAid, InceptionConfig, InfraNodeAid, KeyAlgorithm, KeyTransferability,
    RoleIdentifierError, RotationCommandId, RotationPlan, SecretSeed, Signer, SoftwareCustody,
    SoftwareKeyPair, finalize_rotation, incept, prepare_rotation,
};
use selo_verify::{VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

const TWO: NonZeroUsize = match NonZeroUsize::new(2) {
    Some(value) => value,
    None => unreachable!(),
};
const PROOF_TTL: NonZeroU64 = match NonZeroU64::new(39) {
    Some(value) => value,
    None => unreachable!(),
};
const GRANT_EXPIRY: AuthorityTime = AuthorityTime(32);
const HOSTING_EXPIRY: AuthorityTime = AuthorityTime(48);
const CONTROLLER_REVISION: u64 = 3;
const BROKER_REVISION: u64 = 5;

const SCENARIOS: [GrantScenario; 6] = [
    GrantScenario::Permitted,
    GrantScenario::OperationExcluded,
    GrantScenario::SendCannotStop,
    GrantScenario::SendCannotAdminister,
    GrantScenario::WrongDepth,
    GrantScenario::FreshSession,
];

fn name<N: TryFrom<Box<str>, Error = IdentityNameError>>(
    value: &str,
) -> Result<N, Box<dyn std::error::Error>> {
    N::try_from(Box::from(value))
        .map_err(|err| format!("invalid test name {value}: {err:?}").into())
}

fn make_keypair(
    algorithm: KeyAlgorithm,
    transferability: KeyTransferability,
    seed_byte: u8,
) -> Result<SoftwareKeyPair, Box<dyn std::error::Error>> {
    let mut seed = [seed_byte; 32];
    let secret = SecretSeed::from_bytes(&mut seed)?;
    Ok(SoftwareKeyPair::from_seed_with_transferability(
        algorithm,
        transferability,
        secret,
    )?)
}

fn make_basic_aid(keypair: &SoftwareKeyPair) -> Result<PrincipalAid, Box<dyn std::error::Error>> {
    let vk = keypair.current_verifying_key()?;
    Ok(controller_mesh_principal(&ControllerAid::new(
        Identifier::Basic(BasicPrefix::from_matter(
            vk.as_matter().clone().into_static(),
        )),
    )?)?)
}

fn make_single_authority(
    keypair: &SoftwareKeyPair,
) -> Result<ResolvedKeyAuthority, Box<dyn std::error::Error>> {
    let vk = keypair.current_verifying_key()?;
    Ok(ResolvedKeyAuthority::new(
        vec![vk],
        SigningThreshold::Simple(1),
    )?)
}

#[derive(Debug)]
enum FixtureLockError {
    Poisoned,
}

impl std::fmt::Display for FixtureLockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("fixture lock poisoned")
    }
}

impl std::error::Error for FixtureLockError {}

fn lock_state(
    state: &Mutex<SharedFixtureState>,
) -> Result<MutexGuard<'_, SharedFixtureState>, FixtureLockError> {
    state.lock().map_err(|poisoned: PoisonError<_>| {
        drop(poisoned);
        FixtureLockError::Poisoned
    })
}

struct SharedFixtureState {
    algorithm: KeyAlgorithm,
    bindings: [RequestBinding; SCENARIOS.len()],
    now: AuthorityTime,
    epoch: VerificationEpoch,
    verification: VerificationChange,
    issuers: BTreeMap<PrincipalAid, IssuerAuthority>,
    callers: [CallerAuthority; 2],
    unavailable_authority: bool,
    trusted_infra_roots: BTreeSet<InfraNodeAid>,
    authorities: BTreeMap<PrincipalAid, ResolvedKeyAuthority>,
    controller_key: SoftwareKeyPair,
    broker_key: SoftwareKeyPair,
    topic_grants: Vec<TopicPublicationGrant>,
}

impl SharedFixtureState {
    fn new(algorithm: KeyAlgorithm) -> Result<Self, Box<dyn std::error::Error>> {
        let caller_key = make_keypair(algorithm, KeyTransferability::Transferable, 0x11)?;
        let host_key = make_keypair(algorithm, KeyTransferability::NonTransferable, 0x22)?;
        let controller_key = make_keypair(algorithm, KeyTransferability::Transferable, 0x33)?;
        let broker_key = make_keypair(algorithm, KeyTransferability::Transferable, 0x44)?;

        let caller_aid = make_basic_aid(&caller_key)?;
        let host_infra = bootstrap_infra_node_aid(&host_key)?;
        let controller_aid = make_basic_aid(&controller_key)?;
        let broker_aid = make_basic_aid(&broker_key)?;
        let permitted = build_permitted_binding(
            caller_aid.clone(),
            infra_mesh_node(&host_infra)?,
            controller_aid.clone(),
            broker_aid.clone(),
        )?;
        let bindings = build_scenario_bindings(&permitted, &controller_aid)?;
        let issuers = active_issuers(&controller_aid, &broker_aid);
        let authorities = BTreeMap::from([
            (caller_aid, make_single_authority(&caller_key)?),
            (controller_aid, make_single_authority(&controller_key)?),
            (broker_aid, make_single_authority(&broker_key)?),
        ]);

        Ok(Self {
            algorithm,
            bindings,
            now: AuthorityTime(1),
            epoch: VerificationEpoch(1),
            verification: VerificationChange::Restore,
            issuers,
            callers: [CallerAuthority::Current; 2],
            unavailable_authority: false,
            trusted_infra_roots: BTreeSet::from([host_infra]),
            authorities,
            controller_key,
            broker_key,
            topic_grants: Vec::new(),
        })
    }

    fn binding(&self, scenario: GrantScenario) -> &RequestBinding {
        let idx = match scenario {
            GrantScenario::Permitted => 0,
            GrantScenario::OperationExcluded => 1,
            GrantScenario::SendCannotStop => 2,
            GrantScenario::SendCannotAdminister => 3,
            GrantScenario::WrongDepth => 4,
            GrantScenario::FreshSession => 5,
        };
        &self.bindings[idx]
    }

    fn caller_slot(&self, caller: &CallerSession) -> Option<usize> {
        [GrantScenario::Permitted, GrantScenario::FreshSession]
            .into_iter()
            .position(|scenario| self.binding(scenario).caller == *caller)
    }

    fn signed_delegation(
        &self,
        binding: &RequestBinding,
    ) -> Result<Vec<SignedDelegationGrant>, SeloIdentityError> {
        let permitted = self.binding(GrantScenario::Permitted);
        let parent_id: GrantId = "EGZpeHR1cmUtcGFyZW50AAAAAAAAAAAAAAAAAAAAAAAA"
            .parse()
            .map_err(|_err| SeloIdentityError::InvalidIdentifier)?;
        let leaf_id: GrantId = "EGZpeHR1cmUtbGVhZgAAAAAAAAAAAAAAAAAAAAAAAAAA"
            .parse()
            .map_err(|_err| SeloIdentityError::InvalidIdentifier)?;
        let scopes = BTreeSet::from([permitted.scope.clone()]);

        if *binding == *self.binding(GrantScenario::WrongDepth) {
            let root = DelegationGrant {
                id: parent_id,
                deployment: binding.deployment.clone(),
                parent: GrantParent::Root,
                issuer: permitted.scope.actor.controller.clone(),
                subject: binding.caller.principal.clone(),
                issuer_revision: CONTROLLER_REVISION,
                expires_at: GRANT_EXPIRY,
                scopes,
            };
            return Ok(vec![SignedDelegationGrant::sign(
                root,
                &self.controller_key,
                Some(0),
            )?]);
        }

        let root = DelegationGrant {
            id: parent_id.clone(),
            deployment: binding.deployment.clone(),
            parent: GrantParent::Root,
            issuer: permitted.scope.actor.controller.clone(),
            subject: permitted.grant_issuer.clone(),
            issuer_revision: CONTROLLER_REVISION,
            expires_at: GRANT_EXPIRY,
            scopes: scopes.clone(),
        };
        let leaf = DelegationGrant {
            id: leaf_id,
            deployment: binding.deployment.clone(),
            parent: GrantParent::Delegated(parent_id),
            issuer: permitted.grant_issuer.clone(),
            subject: binding.caller.principal.clone(),
            issuer_revision: BROKER_REVISION,
            expires_at: GRANT_EXPIRY,
            scopes,
        };
        Ok(vec![
            SignedDelegationGrant::sign(root, &self.controller_key, Some(0))?,
            SignedDelegationGrant::sign(leaf, &self.broker_key, Some(0))?,
        ])
    }

    fn unsigned_delegation(
        &self,
        binding: &RequestBinding,
    ) -> Result<DelegationChain, GrantRefusal> {
        let grants = self
            .signed_delegation(binding)
            .map_err(|_err| GrantRefusal::Empty)?
            .into_iter()
            .map(|signed| DelegationGrant {
                id: signed.id,
                deployment: signed.deployment,
                parent: signed.parent,
                issuer: signed.issuer,
                subject: signed.subject,
                issuer_revision: signed.issuer_revision,
                expires_at: signed.expires_at,
                scopes: signed.scopes,
            })
            .collect();
        DelegationChain::new(
            grants,
            DelegationLimits {
                depth: TWO,
                scopes_per_grant: NonZeroUsize::MIN,
            },
        )
    }
}

fn build_permitted_binding(
    caller_aid: PrincipalAid,
    host_node: NodeAid,
    controller_aid: PrincipalAid,
    broker_aid: PrincipalAid,
) -> Result<RequestBinding, Box<dyn std::error::Error>> {
    Ok(RequestBinding {
        caller: CallerSession {
            principal: caller_aid,
            runtime: name("selo-caller-rt-1")?,
        },
        deployment: name("selo-conformance")?,
        scope: RequestScope {
            tenant: name("selo-tenant")?,
            actor: ScopedActorId {
                controller: controller_aid,
                name: name("counter")?,
            },
            protocol: name("counter-v1")?,
            operation: Operation {
                name: name("Read")?,
                permission: OperationPermission::Send,
            },
        },
        target: ActorHost {
            node: host_node,
            runtime: name("selo-host-rt-1")?,
            generation: 1,
        },
        sequence: 7,
        grant_issuer: broker_aid,
        authority_revision: BROKER_REVISION,
        forwarding: None,
    })
}

fn build_scenario_bindings(
    permitted: &RequestBinding,
    controller_aid: &PrincipalAid,
) -> Result<[RequestBinding; SCENARIOS.len()], Box<dyn std::error::Error>> {
    let mut excluded = permitted.clone();
    excluded.scope.operation.name = name("Increment")?;
    let mut stop = permitted.clone();
    stop.scope.operation.permission = OperationPermission::Stop;
    let mut admin = permitted.clone();
    admin.scope.operation.permission = OperationPermission::Administer;
    let mut wrong_depth = permitted.clone();
    wrong_depth.grant_issuer = controller_aid.clone();
    wrong_depth.authority_revision = CONTROLLER_REVISION;
    let mut fresh = permitted.clone();
    fresh.caller.runtime = name("selo-caller-rt-2")?;
    Ok([permitted.clone(), excluded, stop, admin, wrong_depth, fresh])
}

fn active_issuers(
    controller: &PrincipalAid,
    broker: &PrincipalAid,
) -> BTreeMap<PrincipalAid, IssuerAuthority> {
    BTreeMap::from([
        (
            controller.clone(),
            IssuerAuthority::Active {
                revision: CONTROLLER_REVISION,
            },
        ),
        (
            broker.clone(),
            IssuerAuthority::Active {
                revision: BROKER_REVISION,
            },
        ),
    ])
}

struct SharedKeyDirectory {
    state: Arc<Mutex<SharedFixtureState>>,
}

impl KeyDirectory for SharedKeyDirectory {
    fn current_epoch(&self) -> Result<VerificationEpoch, KeyLookupError> {
        let state = lock_state(&self.state).map_err(|_err| KeyLookupError::Unavailable {
            reason: "fixture lock poisoned".to_owned(),
        })?;
        match state.verification {
            VerificationChange::Stale => Err(KeyLookupError::Stale {
                reason: "fixture forced stale".to_owned(),
            }),
            VerificationChange::Unavailable => Err(KeyLookupError::Unavailable {
                reason: "fixture forced unavailable".to_owned(),
            }),
            VerificationChange::Restore => Ok(state.epoch),
        }
    }

    fn current_time(&self) -> Result<AuthorityTime, KeyLookupError> {
        let state = lock_state(&self.state).map_err(|_err| KeyLookupError::Unavailable {
            reason: "fixture lock poisoned".to_owned(),
        })?;
        match state.verification {
            VerificationChange::Stale => Err(KeyLookupError::Stale {
                reason: "fixture forced stale".to_owned(),
            }),
            VerificationChange::Unavailable => Err(KeyLookupError::Unavailable {
                reason: "fixture forced unavailable".to_owned(),
            }),
            VerificationChange::Restore => Ok(state.now),
        }
    }

    fn infra_trust(&self, aid: &InfraNodeAid) -> Result<InfraTrustStatus, KeyLookupError> {
        let state = lock_state(&self.state).map_err(|_err| KeyLookupError::Unavailable {
            reason: "fixture lock poisoned".to_owned(),
        })?;
        if state.trusted_infra_roots.contains(aid) {
            Ok(InfraTrustStatus::Trusted)
        } else {
            Ok(InfraTrustStatus::Untrusted)
        }
    }

    fn lookup_key_authority(
        &self,
        aid: &PrincipalAid,
    ) -> Result<ResolvedKeyAuthority, KeyLookupError> {
        let state = lock_state(&self.state).map_err(|_err| KeyLookupError::Unavailable {
            reason: "fixture lock poisoned".to_owned(),
        })?;
        state
            .authorities
            .get(aid)
            .cloned()
            .ok_or(KeyLookupError::UnknownAid)
    }

    fn topic_authority(
        &self,
        binding: &TopicPublicationBinding,
    ) -> Result<TopicAuthorityStatus, KeyLookupError> {
        let state = lock_state(&self.state).map_err(|_err| KeyLookupError::Unavailable {
            reason: "fixture lock poisoned".to_owned(),
        })?;
        let active = state.topic_grants.iter().find_map(|grant| {
            let fields_match = grant.deployment == binding.deployment
                && grant.tenant == binding.tenant
                && grant.topic == binding.topic
                && grant.publisher_node == binding.publisher.node
                && grant.principal == binding.publisher.principal
                && grant.controller == binding.publisher.actor.controller
                && grant.grant_issuer == binding.grant_issuer
                && grant.authority_revision == binding.authority_revision
                && binding.expires_at <= grant.expires_at;
            if !fields_match {
                return None;
            }
            if state.now >= grant.expires_at {
                Some(TopicAuthorityStatus::Expired)
            } else {
                Some(TopicAuthorityStatus::Active)
            }
        });
        Ok(active.unwrap_or(TopicAuthorityStatus::Denied))
    }
}

struct SharedDelegationSource {
    state: Arc<Mutex<SharedFixtureState>>,
}

impl DelegationSource for SharedDelegationSource {
    fn delegation_for(
        &self,
        binding: &RequestBinding,
    ) -> Result<Vec<SignedDelegationGrant>, SeloIdentityError> {
        let state =
            lock_state(&self.state).map_err(|err| SeloIdentityError::DelegationUnavailable {
                reason: err.to_string(),
            })?;
        state.signed_delegation(binding)
    }
}

struct SharedAuthorityGuard {
    snapshot: AuthoritySnapshot,
}

impl std::ops::Deref for SharedAuthorityGuard {
    type Target = AuthoritySnapshot;

    fn deref(&self) -> &Self::Target {
        &self.snapshot
    }
}

struct SharedAuthorityPolicy {
    state: Arc<Mutex<SharedFixtureState>>,
}

impl AuthorizationPolicy for SharedAuthorityPolicy {
    type Error = FixtureLockError;
    type Guard<'a> = SharedAuthorityGuard;

    fn current<'a>(
        &'a self,
        request: &RequestBinding,
    ) -> Result<Self::Guard<'a>, AuthorizationRefusal<Self::Error>> {
        let lease = lock_state(&self.state)
            .map_err(|cause| AuthorizationRefusal::Unavailable(Some(cause)))?;
        if lease.unavailable_authority {
            return Err(AuthorizationRefusal::Unavailable(None));
        }
        let configured = lease.binding(GrantScenario::Permitted);
        let caller = lease.caller_slot(&request.caller);
        let current = caller.map_or(CallerAuthority::Unknown, |slot| lease.callers[slot]);
        let local_delegation = caller
            .map(|_| lease.unsigned_delegation(request))
            .transpose()
            .map_err(AuthorizationRefusal::Delegation)?;
        Ok(SharedAuthorityGuard {
            snapshot: AuthoritySnapshot {
                epoch: lease.epoch,
                now: lease.now,
                caller: current,
                hosting: HostingGrant {
                    deployment: configured.deployment.clone(),
                    target: HostedActor {
                        actor: configured.scope.actor.clone(),
                        placement: configured.target.clone(),
                    },
                    controller_revision: CONTROLLER_REVISION,
                    expires_at: HOSTING_EXPIRY,
                },
                root: DelegationRoot {
                    deployment: configured.deployment.clone(),
                    issuer: configured.scope.actor.controller.clone(),
                    expires_at: GRANT_EXPIRY,
                    depth: DelegationDepth::Exactly(TWO),
                    scopes: BTreeSet::from([configured.scope.clone()]),
                },
                issuers: lease.issuers.clone(),
                local_delegation,
            },
        })
    }
}

struct SeloConformanceFixture {
    state: Arc<Mutex<SharedFixtureState>>,
}

impl SeloConformanceFixture {
    fn new(algorithm: KeyAlgorithm) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            state: Arc::new(Mutex::new(SharedFixtureState::new(algorithm)?)),
        })
    }

    fn open_provider(
        &self,
        role: IdentityRole,
    ) -> Result<
        SeloIdentityProvider<SoftwareKeyPair, SharedKeyDirectory, Arc<SharedDelegationSource>>,
        Box<dyn std::error::Error>,
    > {
        Ok(self.open(role)?.provider)
    }
}

#[derive(Debug)]
struct FixtureSetupError(String);

impl std::fmt::Display for FixtureSetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FixtureSetupError {}

impl IdentityFixture for SeloConformanceFixture {
    type Provider =
        SeloIdentityProvider<SoftwareKeyPair, SharedKeyDirectory, Arc<SharedDelegationSource>>;
    type Policy = SharedAuthorityPolicy;
    type Error = FixtureSetupError;

    fn transcript(&self, scenario: GrantScenario) -> Result<IdentityTranscript, Self::Error> {
        let state = lock_state(&self.state).map_err(|err| FixtureSetupError(err.to_string()))?;
        Ok(IdentityTranscript {
            binding: state.binding(scenario).clone(),
            request: Box::from(&b"selo conformance request payload"[..]),
            reply: Box::from(&b"selo conformance reply payload"[..]),
        })
    }

    fn open(
        &self,
        role: IdentityRole,
    ) -> Result<IdentityEndpoint<Self::Provider, Self::Policy>, Self::Error> {
        let state = lock_state(&self.state).map_err(|err| FixtureSetupError(err.to_string()))?;
        let permitted = state.binding(GrantScenario::Permitted);
        let (signer_aid, seed, transferability, key_index) = match role {
            IdentityRole::Caller => (
                permitted.caller.principal.clone(),
                0x11,
                KeyTransferability::Transferable,
                Some(0),
            ),
            IdentityRole::Host => (
                PrincipalAid::from(permitted.target.node.clone()),
                0x22,
                KeyTransferability::NonTransferable,
                None,
            ),
        };
        let algorithm = state.algorithm;
        drop(state);

        let signer = make_keypair(algorithm, transferability, seed)
            .map_err(|err| FixtureSetupError(err.to_string()))?;
        let provider = SeloIdentityProvider::new(
            signer_aid,
            signer,
            key_index,
            SharedKeyDirectory {
                state: Arc::clone(&self.state),
            },
            Arc::new(SharedDelegationSource {
                state: Arc::clone(&self.state),
            }),
            PROOF_TTL,
        )
        .map_err(|err| FixtureSetupError(err.to_string()))?;

        Ok(IdentityEndpoint {
            provider,
            policy: SharedAuthorityPolicy {
                state: Arc::clone(&self.state),
            },
        })
    }

    fn authority(&self, change: AuthorityChange) -> Result<(), Self::Error> {
        let mut state =
            lock_state(&self.state).map_err(|err| FixtureSetupError(err.to_string()))?;
        match change {
            AuthorityChange::Revoke(issuer) => {
                if let Some(entry) = state.issuers.get_mut(&issuer) {
                    *entry = IssuerAuthority::Revoked;
                }
            }
            AuthorityChange::Rotate { issuer, revision } => {
                if let Some(entry) = state.issuers.get_mut(&issuer) {
                    *entry = IssuerAuthority::Active { revision };
                }
            }
            AuthorityChange::AdvanceEpoch(epoch) => state.epoch = epoch,
            AuthorityChange::Advance(now) => state.now = now,
            AuthorityChange::Retire(caller) => {
                if let Some(slot) = state.caller_slot(&caller) {
                    state.callers[slot] = CallerAuthority::Retired;
                }
            }
            AuthorityChange::Unavailable => state.unavailable_authority = true,
            AuthorityChange::Restore => {
                state.unavailable_authority = false;
                let permitted = state.binding(GrantScenario::Permitted);
                let controller = permitted.scope.actor.controller.clone();
                let broker = permitted.grant_issuer.clone();
                state.issuers = active_issuers(&controller, &broker);
            }
        }
        Ok(())
    }

    fn verification(&self, change: VerificationChange) -> Result<(), Self::Error> {
        let mut state =
            lock_state(&self.state).map_err(|err| FixtureSetupError(err.to_string()))?;
        state.verification = change;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum InboundPolicy {
    Admit,
    Refuse,
}

/// The delegation root and live issuer state a test deployment reports for every request.
struct RootedDelegation {
    deployment: DeploymentId,
    issuer: PrincipalAid,
    scopes: BTreeSet<RequestScope>,
    issuers: BTreeMap<PrincipalAid, IssuerAuthority>,
}

impl RootedDelegation {
    /// The conformance fixture's root: its controller delegates `permitted`'s scope, and both
    /// the controller and the broker are active at the revisions their grants name.
    fn conformance(permitted: &RequestBinding) -> Self {
        Self {
            deployment: permitted.deployment.clone(),
            issuer: permitted.scope.actor.controller.clone(),
            scopes: BTreeSet::from([permitted.scope.clone()]),
            issuers: active_issuers(&permitted.scope.actor.controller, &permitted.grant_issuer),
        }
    }
}

struct TestMeshAuthority {
    inbound: InboundPolicy,
    delegation: Option<RootedDelegation>,
}

impl MeshAuthority for TestMeshAuthority {
    fn responder_authority(&self, request: &RequestBinding) -> Option<OwnedResponderAuthority> {
        Some(OwnedResponderAuthority {
            hosting: HostingGrant {
                deployment: request.deployment.clone(),
                target: HostedActor {
                    actor: request.scope.actor.clone(),
                    placement: request.target.clone(),
                },
                controller_revision: CONTROLLER_REVISION,
                expires_at: HOSTING_EXPIRY,
            },
            controller: IssuerAuthority::Active {
                revision: CONTROLLER_REVISION,
            },
            authoritative_epoch: None,
        })
    }

    fn delegation_authority(&self, _request: &RequestBinding) -> Option<DelegationAuthority> {
        self.delegation
            .as_ref()
            .map(|delegation| DelegationAuthority {
                root: DelegationRoot {
                    deployment: delegation.deployment.clone(),
                    issuer: delegation.issuer.clone(),
                    expires_at: GRANT_EXPIRY,
                    depth: DelegationDepth::Exactly(TWO),
                    scopes: delegation.scopes.clone(),
                },
                issuers: delegation.issuers.clone(),
            })
    }

    fn authorize_inbound(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial> {
        match self.inbound {
            InboundPolicy::Admit => Ok(()),
            InboundPolicy::Refuse => Err(AuthorizationDenial::Forbidden),
        }
    }

    fn authorize_forwarding(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), ForwardingRefusal> {
        match self.inbound {
            InboundPolicy::Admit => Ok(()),
            InboundPolicy::Refuse => Err(ForwardingRefusal::PolicyDenied),
        }
    }
}

fn dummy_network() -> Network {
    Network::client(
        ConnectionEndpoints {
            addresses: vec!["tls/127.0.0.1:7447".to_owned()],
            certificate: CredentialSource::Base64(Box::from("AA==")),
            private_key: CredentialSource::Base64(Box::from("AA==")),
        },
        CredentialSource::Base64(Box::from("AA==")),
    )
}

#[tokio::test]
async fn bombay_identity_conformance_passes_ed25519() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    run_identity_conformance(&fixture).await?;
    Ok(())
}

#[tokio::test]
async fn bombay_identity_conformance_passes_secp256r1() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Secp256r1)?;
    run_identity_conformance(&fixture).await?;
    Ok(())
}

#[test]
fn infra_node_aid_bootstrap_whitelists_ed25519n_and_ecdsa256r1n() -> TestOutcome {
    let ed_n = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        1,
    )?;
    let p256_n = make_keypair(
        KeyAlgorithm::Secp256r1,
        KeyTransferability::NonTransferable,
        2,
    )?;
    let ed_t = make_keypair(KeyAlgorithm::Ed25519, KeyTransferability::Transferable, 3)?;
    let p256_t = make_keypair(KeyAlgorithm::Secp256r1, KeyTransferability::Transferable, 4)?;

    let ed_infra = bootstrap_infra_node_aid(&ed_n)?;
    let p256_infra = bootstrap_infra_node_aid(&p256_n)?;
    assert!(ed_infra.to_qb64().starts_with('B'));
    assert!(p256_infra.to_qb64().starts_with("1AAI"));

    assert!(matches!(
        bootstrap_infra_node_aid(&ed_t),
        Err(SeloIdentityError::UnsupportedInfraKey)
    ));
    assert!(matches!(
        bootstrap_infra_node_aid(&p256_t),
        Err(SeloIdentityError::UnsupportedInfraKey)
    ));
    assert!(matches!(
        verify_deployment_roots(&ed_infra, &BTreeSet::from([p256_infra])),
        Err(SeloIdentityError::UntrustedDeploymentRoot)
    ));
    verify_deployment_roots(&ed_infra, &BTreeSet::from([ed_infra.clone()]))?;
    Ok(())
}

#[test]
fn infra_node_aid_parse_distinguishes_invalid_and_transferable_prefixes() -> TestOutcome {
    let ed_n = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        1,
    )?;
    let ed_infra = bootstrap_infra_node_aid(&ed_n)?;
    let ed_t = make_keypair(KeyAlgorithm::Ed25519, KeyTransferability::Transferable, 3)?;
    assert_eq!(
        InfraNodeAid::parse(&ed_t.current_verifying_key()?.to_qb64()),
        Err(RoleIdentifierError::TransferableInfraPrefix)
    );
    assert_eq!(
        InfraNodeAid::parse("EGZpeHR1cmUtbm9kZQAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        Err(RoleIdentifierError::Malformed)
    );
    assert_eq!(InfraNodeAid::parse(""), Err(RoleIdentifierError::Malformed));
    assert!(matches!(
        bootstrap_infra_node_aid(&ed_t),
        Err(SeloIdentityError::UnsupportedInfraKey)
    ));
    // A non-transferable secp256k1 prefix is a valid infrastructure identifier, but mesh
    // proofs carry only Ed25519 and P-256 signatures, so the mesh refuses to sign as it.
    let k1_pair = KeyPair::<Secp256k1>::generate()?;
    let k1_infra = InfraNodeAid::new(BasicPrefix::from_matter(
        k1_pair.verfer(VerKeyCode::ECDSA256k1N)?.into_static(),
    ))?;
    assert!(matches!(
        SeloIdentityProvider::new(
            PrincipalAid::from(infra_mesh_node(&k1_infra)?),
            make_keypair(
                KeyAlgorithm::Ed25519,
                KeyTransferability::NonTransferable,
                1,
            )?,
            None,
            VerifiedKelDirectory::new(
                Verifier::new(VerificationPolicy::standard()),
                BTreeSet::from([k1_infra]),
                VerificationEpoch(1),
                AuthorityTime(1),
            ),
            StaticDelegationSource::empty(),
            PROOF_TTL,
        ),
        Err(SeloIdentityError::UnsupportedInfraKey)
    ));
    assert!(matches!(
        verify_deployment_roots(&ed_infra, &BTreeSet::new()),
        Err(SeloIdentityError::UntrustedDeploymentRoot)
    ));
    Ok(())
}

#[tokio::test]
async fn verify_rejects_untrusted_peer_basic_prefix_and_unknown_transferable_prefix() -> TestOutcome
{
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let transcript = fixture.transcript(GrantScenario::Permitted)?;
    let caller = fixture.open_provider(IdentityRole::Caller)?;
    let host = fixture.open_provider(IdentityRole::Host)?;

    let req_proof = caller
        .protect(ProtectionInput {
            protected: &transcript.request,
            subject: ProofSubject::Request(&transcript.binding),
        })
        .await?;
    host.verify(VerificationInput {
        protected: &transcript.request,
        proof: &req_proof,
        context: VerificationContext::InboundRequest {
            deployment: &transcript.binding.deployment,
        },
    })
    .await
    .map_err(|err| format!("{err:?}"))?;

    lock_state(&fixture.state)?
        .authorities
        .remove(&transcript.binding.caller.principal);
    assert!(matches!(
        host.verify(VerificationInput {
            protected: &transcript.request,
            proof: &req_proof,
            context: VerificationContext::InboundRequest {
                deployment: &transcript.binding.deployment,
            },
        })
        .await,
        Err(VerificationFailure::Invalid(InvalidEvidence::Proof(_)))
    ));

    let reply_proof = host
        .protect(ProtectionInput {
            protected: &transcript.reply,
            subject: ProofSubject::Reply(&transcript.binding),
        })
        .await?;
    lock_state(&fixture.state)?.trusted_infra_roots.clear();
    assert!(matches!(
        caller
            .verify(VerificationInput {
                protected: &transcript.reply,
                proof: &reply_proof,
                context: VerificationContext::Expected(ProofSubject::Reply(&transcript.binding)),
            })
            .await,
        Err(VerificationFailure::Invalid(InvalidEvidence::Proof(_)))
    ));
    Ok(())
}

#[tokio::test]
async fn verify_rejects_signer_role_mismatch_and_forged_or_spliced_delegations() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let transcript = fixture.transcript(GrantScenario::Permitted)?;
    let caller = fixture.open_provider(IdentityRole::Caller)?;
    let host = fixture.open_provider(IdentityRole::Host)?;
    let caller_key = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::Transferable,
        0x11,
    )?;

    assert!(matches!(
        caller
            .protect(ProtectionInput {
                protected: &transcript.reply,
                subject: ProofSubject::Reply(&transcript.binding),
            })
            .await,
        Err(SeloIdentityError::SignerRoleMismatch)
    ));

    let fake_reply_body = ProofEnvelopeBody::Reply(transcript.binding.clone());
    let fake_bytes = resign_envelope(
        &caller_key,
        &transcript.binding.caller.principal,
        fake_reply_body,
        &transcript.reply,
    )?;
    assert!(matches!(
        caller
            .verify(VerificationInput {
                protected: &transcript.reply,
                proof: &fake_bytes,
                context: VerificationContext::Expected(ProofSubject::Reply(&transcript.binding)),
            })
            .await,
        Err(VerificationFailure::Invalid(InvalidEvidence::Binding))
    ));

    let req_proof = caller
        .protect(ProtectionInput {
            protected: &transcript.request,
            subject: ProofSubject::Request(&transcript.binding),
        })
        .await?;
    let mut forged = decode_proof_envelope(&req_proof)?;
    if let ProofEnvelopeBody::Request {
        ref mut delegation, ..
    } = forged.proof
    {
        delegation[0].issuer_revision = 999;
    }
    let tampered = resign_envelope(
        &caller_key,
        &forged.signer,
        forged.proof,
        &transcript.request,
    )?;
    assert!(matches!(
        host.verify(VerificationInput {
            protected: &transcript.request,
            proof: &tampered,
            context: VerificationContext::InboundRequest {
                deployment: &transcript.binding.deployment,
            },
        })
        .await,
        Err(VerificationFailure::Invalid(InvalidEvidence::Proof(_)))
    ));

    let mut spliced = decode_proof_envelope(&req_proof)?;
    if let ProofEnvelopeBody::Request {
        ref mut binding, ..
    } = spliced.proof
    {
        binding.deployment = name("other-deployment")?;
    }
    let spliced_bytes = resign_envelope(
        &caller_key,
        &spliced.signer,
        spliced.proof,
        &transcript.request,
    )?;
    let other_dep: DeploymentId = name("other-deployment")?;
    assert!(matches!(
        host.verify(VerificationInput {
            protected: &transcript.request,
            proof: &spliced_bytes,
            context: VerificationContext::InboundRequest {
                deployment: &other_dep,
            },
        })
        .await,
        Err(VerificationFailure::Invalid(InvalidEvidence::Binding))
    ));
    Ok(())
}

fn resign_envelope(
    signer: &SoftwareKeyPair,
    signer_aid: &PrincipalAid,
    proof: ProofEnvelopeBody,
    protected: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let epoch = VerificationEpoch(1);
    let expires_at = AuthorityTime(40);
    let transcript = proof_signing_transcript(epoch, expires_at, signer_aid, &proof, protected)?;
    let signature = ProofSignature::from_siger(&signer.sign_indexed(&transcript, 0, None)?)?;
    Ok(encode_proof_envelope(&ProofEnvelope {
        epoch,
        expires_at,
        signer: signer_aid.clone(),
        proof,
        signature,
    })?)
}

#[tokio::test]
async fn verify_enforces_epoch_bump_and_exclusive_expiry() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let transcript = fixture.transcript(GrantScenario::Permitted)?;
    let caller = fixture.open_provider(IdentityRole::Caller)?;
    let host = fixture.open_provider(IdentityRole::Host)?;

    let req_proof = caller
        .protect(ProtectionInput {
            protected: &transcript.request,
            subject: ProofSubject::Request(&transcript.binding),
        })
        .await?;
    fixture.authority(AuthorityChange::AdvanceEpoch(VerificationEpoch(2)))?;
    assert!(matches!(
        host.verify(VerificationInput {
            protected: &transcript.request,
            proof: &req_proof,
            context: VerificationContext::InboundRequest {
                deployment: &transcript.binding.deployment,
            },
        })
        .await,
        Err(VerificationFailure::Stale(_))
    ));

    let fixture2 = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let t2 = fixture2.transcript(GrantScenario::Permitted)?;
    let c2 = fixture2.open_provider(IdentityRole::Caller)?;
    let h2 = fixture2.open_provider(IdentityRole::Host)?;
    let p2 = c2
        .protect(ProtectionInput {
            protected: &t2.request,
            subject: ProofSubject::Request(&t2.binding),
        })
        .await?;
    fixture2.authority(AuthorityChange::Advance(AuthorityTime(40)))?;
    assert!(matches!(
        h2.verify(VerificationInput {
            protected: &t2.request,
            proof: &p2,
            context: VerificationContext::InboundRequest {
                deployment: &t2.binding.deployment,
            },
        })
        .await,
        Err(VerificationFailure::Stale(_))
    ));
    Ok(())
}

#[tokio::test]
async fn discovery_advertisement_supports_long_endpoint_and_inner_expiry() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let host = fixture.open_provider(IdentityRole::Host)?;
    let binding = fixture.transcript(GrantScenario::Permitted)?.binding;
    let long_endpoint = format!("bombay/v1/dep/{}", "a".repeat(500));
    let adv = NodeAdvertisement::new(
        NodeAdvertisementInput {
            deployment: binding.deployment.clone(),
            tenant: binding.scope.tenant.clone(),
            node: binding.target.node.clone(),
            runtime: binding.target.runtime.clone(),
            version: AdvertisementVersion {
                epoch: DiscoveryEpoch::Volatile,
                sequence: 1,
            },
            wire_version: NonZeroU64::MIN,
            route: AdvertisementRouteInput::Direct {
                endpoints: vec![AdvertisementEndpoint::try_from(long_endpoint.as_str())?],
                protocols: vec![AdvertisedProtocol {
                    protocol: binding.scope.protocol.clone(),
                    schema_version: NonZeroU64::MIN,
                }],
                forwarding: ForwardingSupport::Enabled,
            },
            ttl_millis: NonZeroU64::new(10_000).ok_or("nonzero ttl")?,
            expires_at: AuthorityTime(10),
        },
        AdvertisementLimits::standard(),
    )?;
    let adv_proof = host
        .protect(ProtectionInput {
            protected: b"adv-bytes",
            subject: ProofSubject::NodeAdvertisement(&adv),
        })
        .await?;
    let decoded = decode_proof_envelope(&adv_proof)?;
    assert_eq!(encode_proof_envelope(&decoded)?, adv_proof.as_ref());

    let verified = host
        .verify(VerificationInput {
            protected: b"adv-bytes",
            proof: &adv_proof,
            context: VerificationContext::InboundAdvertisement {
                deployment: &binding.deployment,
                expected_node: Some(&binding.target.node),
            },
        })
        .await
        .map_err(|err| format!("{err:?}"))?;
    assert_eq!(verified.expires_at, AuthorityTime(10));

    fixture.authority(AuthorityChange::Advance(AuthorityTime(10)))?;
    assert!(matches!(
        host.verify(VerificationInput {
            protected: b"adv-bytes",
            proof: &adv_proof,
            context: VerificationContext::InboundAdvertisement {
                deployment: &binding.deployment,
                expected_node: None,
            },
        })
        .await,
        Err(VerificationFailure::Stale(_))
    ));

    let wd = AdvertisementWithdrawal {
        deployment: binding.deployment,
        tenant: binding.scope.tenant,
        node: binding.target.node,
        runtime: binding.target.runtime,
        version: AdvertisementVersion {
            epoch: DiscoveryEpoch::Volatile,
            sequence: 2,
        },
        expires_at: AuthorityTime(10),
    };
    assert!(matches!(
        host.protect(ProtectionInput {
            protected: b"wd-bytes",
            subject: ProofSubject::AdvertisementWithdrawal(&wd),
        })
        .await,
        Err(SeloIdentityError::ProofStale)
    ));
    Ok(())
}

#[tokio::test]
async fn forward_proof_supports_large_payloads_and_rejects_bad_provenance() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let mut binding = fixture.transcript(GrantScenario::Permitted)?.binding;
    let host = fixture.open_provider(IdentityRole::Host)?;

    assert!(matches!(
        host.protect(ProtectionInput {
            protected: b"fwd",
            subject: ProofSubject::Forward(&binding),
        })
        .await,
        Err(SeloIdentityError::InvalidForwardingProvenance {
            refusal: ForwardingRefusal::Empty
        })
    ));

    binding.forwarding = Some(ForwardingProvenance::single_hop(
        NodeAid::try_from(binding.caller.principal.as_ref().clone())?,
        name("gw-rt-1")?,
    ));
    assert!(matches!(
        host.protect(ProtectionInput {
            protected: b"fwd",
            subject: ProofSubject::Forward(&binding),
        })
        .await,
        Err(SeloIdentityError::InvalidForwardingProvenance {
            refusal: ForwardingRefusal::CallerAsGateway
        })
    ));

    // TargetAsGateway rejected.
    binding.forwarding = Some(ForwardingProvenance::single_hop(
        binding.target.node.clone(),
        name("gw-rt-1")?,
    ));
    assert!(matches!(
        host.protect(ProtectionInput {
            protected: b"fwd",
            subject: ProofSubject::Forward(&binding),
        })
        .await,
        Err(SeloIdentityError::InvalidForwardingProvenance {
            refusal: ForwardingRefusal::TargetAsGateway
        })
    ));

    let gw_key = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0x55,
    )?;
    let gw_infra = bootstrap_infra_node_aid(&gw_key)?;
    lock_state(&fixture.state)?
        .trusted_infra_roots
        .insert(gw_infra.clone());
    let gw_provider = SeloIdentityProvider::new(
        PrincipalAid::from(infra_mesh_node(&gw_infra)?),
        gw_key,
        None,
        SharedKeyDirectory {
            state: Arc::clone(&fixture.state),
        },
        Arc::new(StaticDelegationSource::empty()),
        PROOF_TTL,
    )?;
    binding.forwarding = Some(ForwardingProvenance::single_hop(
        infra_mesh_node(&gw_infra)?,
        name("gw-rt-1")?,
    ));
    let large_forward = vec![0x42u8; 1_200_000];
    let fwd_proof = gw_provider
        .protect(ProtectionInput {
            protected: &large_forward,
            subject: ProofSubject::Forward(&binding),
        })
        .await?;
    host.verify(VerificationInput {
        protected: &large_forward,
        proof: &fwd_proof,
        context: VerificationContext::Expected(ProofSubject::Forward(&binding)),
    })
    .await
    .map_err(|err| format!("{err:?}"))?;

    let too_big = vec![0u8; MAX_PROTECTED_BYTES + 1];
    assert!(matches!(
        gw_provider
            .protect(ProtectionInput {
                protected: &too_big,
                subject: ProofSubject::Forward(&binding),
            })
            .await,
        Err(SeloIdentityError::SizeLimit)
    ));
    Ok(())
}

#[tokio::test]
async fn topic_publication_enforces_full_grant_and_sequence_bound() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let binding = fixture.transcript(GrantScenario::Permitted)?.binding;
    let host = fixture.open_provider(IdentityRole::Host)?;
    let topic = TopicName::try_from("orders/created")?;
    let topic_binding = TopicPublicationBinding {
        deployment: binding.deployment.clone(),
        tenant: binding.scope.tenant.clone(),
        topic: topic.clone(),
        contract: TopicContract::ReplayableHistory,
        schema_version: NonZeroU64::MIN,
        publisher: TopicPublisherId {
            node: binding.target.node.clone(),
            principal: PrincipalAid::from(binding.target.node.clone()),
            runtime: binding.target.runtime.clone(),
            actor: binding.scope.actor.clone(),
        },
        epoch: DiscoveryEpoch::Volatile,
        sequence: 1,
        grant_issuer: binding.grant_issuer.clone(),
        authority_revision: binding.authority_revision,
        expires_at: AuthorityTime(20),
    };
    let topic_proof = host
        .protect(ProtectionInput {
            protected: b"topic-msg",
            subject: ProofSubject::TopicPublication(&topic_binding),
        })
        .await?;
    let ctx = VerificationContext::InboundTopicPublication {
        deployment: &topic_binding.deployment,
        tenant: &topic_binding.tenant,
        topic: &topic,
    };
    assert!(matches!(
        host.verify(VerificationInput {
            protected: b"topic-msg",
            proof: &topic_proof,
            context: ctx,
        })
        .await,
        Err(VerificationFailure::Invalid(InvalidEvidence::Binding))
    ));

    lock_state(&fixture.state)?
        .topic_grants
        .push(TopicPublicationGrant {
            deployment: topic_binding.deployment.clone(),
            tenant: topic_binding.tenant.clone(),
            topic: topic.clone(),
            publisher_node: topic_binding.publisher.node.clone(),
            principal: topic_binding.publisher.principal.clone(),
            controller: topic_binding.publisher.actor.controller.clone(),
            grant_issuer: topic_binding.grant_issuer.clone(),
            authority_revision: topic_binding.authority_revision,
            expires_at: AuthorityTime(25),
        });
    host.verify(VerificationInput {
        protected: b"topic-msg",
        proof: &topic_proof,
        context: ctx,
    })
    .await
    .map_err(|err| format!("{err:?}"))?;

    let mut bad_seq = topic_binding;
    bad_seq.sequence = u64::MAX;
    assert!(matches!(
        host.protect(ProtectionInput {
            protected: b"topic-msg",
            subject: ProofSubject::TopicPublication(&bad_seq),
        })
        .await,
        Err(SeloIdentityError::InvalidTopicSequence)
    ));
    Ok(())
}

#[test]
fn wire_codec_rejects_high_s_trailing_bytes_oversize_and_noncanonical_signatures() -> TestOutcome {
    let ed = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::Transferable,
        0x61,
    )?;
    let ed_vk = ed.current_verifying_key()?;
    assert!(matches!(
        ResolvedKeyAuthority::new(vec![ed_vk.clone()], SigningThreshold::Simple(0)),
        Err(KeyLookupError::MalformedThreshold { .. })
    ));
    assert!(matches!(
        ResolvedKeyAuthority::new(vec![ed_vk.clone(), ed_vk], SigningThreshold::Simple(2)),
        Err(KeyLookupError::UnsupportedMultisigThreshold)
    ));

    let p256_key = make_keypair(
        KeyAlgorithm::Secp256r1,
        KeyTransferability::NonTransferable,
        0x62,
    )?;
    let low_cigar = p256_key.sign_unindexed(b"payload")?;
    ProofSignature::from_cigar(low_cigar.clone())?;
    let low_sig = P256Signature::from_slice(low_cigar.raw())?;
    let high_sig = P256Signature::from_scalars(*low_sig.r(), -*low_sig.s())?;
    let high_cigar = MatterBuilder::new()
        .with_code(SignatureCode::ECDSA256r1Sig)
        .with_raw(high_sig.to_bytes().to_vec())?
        .build()?
        .into_static();
    assert!(matches!(
        ProofSignature::from_cigar(high_cigar),
        Err(SeloIdentityError::HighSNotAllowed)
    ));

    let ed_pair = KeyPair::<Ed25519>::generate()?;
    let raw_sig = ed_pair.sign_indexed(b"msg", 0, IndexMode::Both)?;
    let with_ondex = Siger::new(
        IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_indices(0, 0)?
            .with_raw(raw_sig.raw().to_vec())?,
    );
    assert!(matches!(
        ProofSignature::from_siger(&with_ondex),
        Err(SeloIdentityError::NonCanonicalSignature)
    ));
    let big_indexer = IndexerBuilder::new()
        .with_code(IndexedSigCode::Ed25519BigCrt)
        .with_index(0)?
        .with_raw(raw_sig.raw().to_vec())?;
    assert!(matches!(
        ProofSignature::from_siger(&Siger::new(big_indexer)),
        Err(SeloIdentityError::NonCanonicalSignature)
    ));
    assert!(matches!(
        decode_proof_envelope(&vec![0u8; MAX_PROOF_ENVELOPE_BYTES + 1]),
        Err(SeloIdentityError::SizeLimit)
    ));
    Ok(())
}

#[test]
fn verified_kel_directory_enforces_rotation_rollback_and_duplicity() -> TestOutcome {
    let mut dir = VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        BTreeSet::new(),
        VerificationEpoch(1),
        AuthorityTime(1),
    );
    let mut seed0 = [0x71u8; 32];
    let mut custody =
        SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed0)?)?;
    let cfg = InceptionConfig::from_custody(&custody)?;
    let incepted = incept(&custody, &cfg)?;
    let icp_bytes = incepted.inception_frame.as_bytes().to_vec();
    let aid_str = controller_mesh_principal(&incepted.aid)?.to_qb64();
    let registered = dir.register_kel(&icp_bytes)?;
    assert_eq!(registered.to_qb64(), aid_str);
    assert_eq!(dir.current_epoch()?, VerificationEpoch(1));

    let kel0 = Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&icp_bytes)?;
    let mut controller = incepted.controller;
    let pending = prepare_rotation(
        &mut controller,
        &mut custody,
        &kel0,
        &RotationPlan::new(RotationCommandId::new([0x42u8; 16])?, KeyAlgorithm::Ed25519),
    )?;
    let mut full_stream = icp_bytes.clone();
    full_stream.extend_from_slice(pending.rotation_frame().as_bytes());
    dir.register_kel(&full_stream)?;
    assert_eq!(dir.current_epoch()?, VerificationEpoch(2));
    assert!(matches!(
        dir.register_kel(&icp_bytes),
        Err(KeyLookupError::KelRollback {
            current: 1,
            candidate: 0,
        })
    ));

    let mut alt_seed = [0x71u8; 32];
    let mut alt_custody = SoftwareCustody::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut alt_seed)?,
    )?;
    let alt_cfg = InceptionConfig::from_custody(&alt_custody)?;
    let alt_incepted = incept(&alt_custody, &alt_cfg)?;
    let alt_kel0 = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(alt_incepted.inception_frame.as_bytes())?;
    let mut alt_controller = alt_incepted.controller;
    let alt_pending = prepare_rotation(
        &mut alt_controller,
        &mut alt_custody,
        &alt_kel0,
        &RotationPlan::new(
            RotationCommandId::new([0x99u8; 16])?,
            KeyAlgorithm::Secp256r1,
        ),
    )?;
    let mut forked_stream = icp_bytes;
    forked_stream.extend_from_slice(alt_pending.rotation_frame().as_bytes());
    assert!(matches!(
        dir.register_kel(&forked_stream),
        Err(KeyLookupError::KelDuplicity { sn: 1 })
    ));
    assert!(matches!(
        dir.advance_epoch(VerificationEpoch(1)),
        Err(KeyLookupError::Stale { .. })
    ));
    assert!(matches!(
        dir.advance_time(AuthorityTime(0)),
        Err(KeyLookupError::Stale { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn selo_mesh_identity_production_hooks_fail_closed() -> TestOutcome {
    let host_key = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0x81,
    )?;
    let infra = bootstrap_infra_node_aid(&host_key)?;
    let trusted = BTreeSet::from([infra.clone()]);
    let dir = Arc::new(VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        trusted.clone(),
        VerificationEpoch(1),
        AuthorityTime(10),
    ));
    let mesh = SeloMeshIdentity::bootstrap_infra(
        host_key,
        Arc::clone(&dir),
        Arc::new(StaticDelegationSource::empty()),
        TestMeshAuthority {
            inbound: InboundPolicy::Refuse,
            delegation: None,
        },
        SeloMeshConfig {
            deployment: name("selo-prod")?,
            tenant: name("selo-tenant")?,
            network: dummy_network(),
            discovery_epoch: DiscoveryEpoch::Volatile,
            discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("nonzero ttl")?,
            proof_ttl_ticks: NonZeroU64::new(50).ok_or("nonzero pttl")?,
            wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
        },
        &trusted,
    )?;

    assert_eq!(mesh.assurance(), IdentityAssurance::Cryptographic);
    assert_eq!(mesh.authority_time(), AuthorityTime(10));
    assert_eq!(mesh.advertisement_expires_at(), AuthorityTime(60));
    let mut binding = build_permitted_binding(
        PrincipalAid::from(infra_mesh_node(&infra)?),
        infra_mesh_node(&infra)?,
        PrincipalAid::from(infra_mesh_node(&infra)?),
        PrincipalAid::from(infra_mesh_node(&infra)?),
    )?;
    binding.deployment = name("selo-prod")?;
    assert!(mesh.responder_authority(&binding).is_some());
    assert!(matches!(
        mesh.authorize_topic(&TopicAuthorityRequest {
            deployment: name("selo-prod")?,
            tenant: name("selo-tenant")?,
            topic: TopicName::try_from("t/1")?,
            contract: TopicContract::Ephemeral,
            operation: TopicOperation::Publish,
            actor: binding.scope.actor.clone(),
            principal: binding.caller.principal.clone(),
            grant_issuer: binding.grant_issuer.clone(),
            authority_revision: binding.authority_revision,
        }),
        Err(AuthorizationRefusal::Hosting)
    ));
    let claims = EvidenceClaims {
        epoch: VerificationEpoch(1),
        expires_at: AuthorityTime(60),
        proof: ProofEvidence::Reply(binding.clone()),
    };
    assert_eq!(
        mesh.authorize_inbound(&claims, &binding),
        Err(AuthorizationDenial::Forbidden)
    );
    assert_eq!(
        mesh.authorize_forwarding(&claims, &binding),
        Err(ForwardingRefusal::PolicyDenied)
    );
    let prod_id = Identity::new(
        DeploymentMode::Production,
        name("selo-conformance")?,
        SeloIdentityProvider::new(
            PrincipalAid::from(infra_mesh_node(&infra)?),
            make_keypair(
                KeyAlgorithm::Ed25519,
                KeyTransferability::NonTransferable,
                0x81,
            )?,
            None,
            dir,
            Arc::new(StaticDelegationSource::empty()),
            PROOF_TTL,
        )?,
        SharedAuthorityPolicy {
            state: Arc::new(Mutex::new(SharedFixtureState::new(KeyAlgorithm::Ed25519)?)),
        },
    );
    assert!(prod_id.is_ok());
    Ok(())
}

#[test]
fn selo_mesh_identity_authorize_forwarding_requires_matching_gateway() -> TestOutcome {
    let host_key = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0x81,
    )?;
    let infra = bootstrap_infra_node_aid(&host_key)?;
    let trusted = BTreeSet::from([infra.clone()]);
    let dir = Arc::new(VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        trusted.clone(),
        VerificationEpoch(1),
        AuthorityTime(10),
    ));
    let mesh = SeloMeshIdentity::bootstrap_infra(
        host_key,
        dir,
        Arc::new(StaticDelegationSource::empty()),
        TestMeshAuthority {
            inbound: InboundPolicy::Admit,
            delegation: None,
        },
        SeloMeshConfig {
            deployment: name("selo-prod")?,
            tenant: name("selo-tenant")?,
            network: dummy_network(),
            discovery_epoch: DiscoveryEpoch::Volatile,
            discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("ttl")?,
            proof_ttl_ticks: NonZeroU64::new(50).ok_or("pttl")?,
            wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
        },
        &trusted,
    )?;
    let mut binding = build_permitted_binding(
        PrincipalAid::from(infra_mesh_node(&infra)?),
        infra_mesh_node(&infra)?,
        PrincipalAid::from(infra_mesh_node(&infra)?),
        PrincipalAid::from(infra_mesh_node(&infra)?),
    )?;
    binding.deployment = name("selo-prod")?;
    let req_claims = EvidenceClaims {
        epoch: VerificationEpoch(1),
        expires_at: AuthorityTime(60),
        proof: ProofEvidence::Request {
            binding: binding.clone(),
            delegation: SharedFixtureState::new(KeyAlgorithm::Ed25519)?
                .unsigned_delegation(&binding)
                .map_err(|err| format!("{err:?}"))?,
        },
    };
    assert_eq!(
        mesh.authorize_forwarding(&req_claims, &binding),
        Err(ForwardingRefusal::Empty)
    );
    let foreign_gw = bootstrap_infra_node_aid(&make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0x82,
    )?)?;
    let mut foreign_fwd = binding.clone();
    foreign_fwd.forwarding = Some(ForwardingProvenance::single_hop(
        infra_mesh_node(&foreign_gw)?,
        name("fgw-rt")?,
    ));
    let foreign_req_claims = EvidenceClaims {
        epoch: VerificationEpoch(1),
        expires_at: AuthorityTime(60),
        proof: ProofEvidence::Request {
            binding: foreign_fwd.clone(),
            delegation: SharedFixtureState::new(KeyAlgorithm::Ed25519)?
                .unsigned_delegation(&binding)
                .map_err(|err| format!("{err:?}"))?,
        },
    };
    assert_eq!(
        mesh.authorize_forwarding(&foreign_req_claims, &foreign_fwd),
        Err(ForwardingRefusal::UnexpectedGateway)
    );
    Ok(())
}

#[tokio::test]
async fn topic_publication_expired_grant_returns_stale_and_multi_actor_keys_do_not_collide()
-> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let binding = fixture.transcript(GrantScenario::Permitted)?.binding;
    let host = fixture.open_provider(IdentityRole::Host)?;
    let topic = TopicName::try_from("events/sync")?;
    let topic_binding = TopicPublicationBinding {
        deployment: binding.deployment.clone(),
        tenant: binding.scope.tenant.clone(),
        topic: topic.clone(),
        contract: TopicContract::ReplayableHistory,
        schema_version: NonZeroU64::MIN,
        publisher: TopicPublisherId {
            node: binding.target.node.clone(),
            principal: PrincipalAid::from(binding.target.node.clone()),
            runtime: binding.target.runtime.clone(),
            actor: binding.scope.actor.clone(),
        },
        epoch: DiscoveryEpoch::Volatile,
        sequence: 1,
        grant_issuer: binding.grant_issuer.clone(),
        authority_revision: binding.authority_revision,
        expires_at: AuthorityTime(20),
    };
    let proof = host
        .protect(ProtectionInput {
            protected: b"topic-exp",
            subject: ProofSubject::TopicPublication(&topic_binding),
        })
        .await?;
    let mut dir = VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        BTreeSet::from([infra_node_aid(&binding.target.node)?]),
        VerificationEpoch(1),
        AuthorityTime(1),
    );
    let grant_a = TopicPublicationGrant {
        deployment: topic_binding.deployment.clone(),
        tenant: topic_binding.tenant.clone(),
        topic: topic.clone(),
        publisher_node: topic_binding.publisher.node.clone(),
        principal: topic_binding.publisher.principal.clone(),
        controller: topic_binding.publisher.actor.controller.clone(),
        grant_issuer: topic_binding.grant_issuer.clone(),
        authority_revision: topic_binding.authority_revision,
        expires_at: AuthorityTime(20),
    };
    let grant_b = TopicPublicationGrant {
        principal: binding.caller.principal.clone(),
        ..grant_a.clone()
    };
    dir.grant_topic_authority(grant_a.clone());
    dir.grant_topic_authority(grant_b);
    assert_eq!(
        dir.topic_authority(&topic_binding)?,
        TopicAuthorityStatus::Active
    );
    // Revoking grant_b must NOT evict grant_a.
    dir.revoke_topic_authority(
        &topic_binding.deployment,
        &topic_binding.tenant,
        &topic,
        &topic_binding.publisher.node,
        &binding.caller.principal,
        &topic_binding.publisher.actor.controller,
    );
    assert_eq!(
        dir.topic_authority(&topic_binding)?,
        TopicAuthorityStatus::Active
    );
    // Advancing clock to grant expiry must report Expired (mapped to Stale, never Invalid).
    dir.advance_time(AuthorityTime(20))?;
    assert_eq!(
        dir.topic_authority(&topic_binding)?,
        TopicAuthorityStatus::Expired
    );
    lock_state(&fixture.state)?.topic_grants.push(grant_a);
    fixture.authority(AuthorityChange::Advance(AuthorityTime(20)))?;
    assert!(matches!(
        host.verify(VerificationInput {
            protected: b"topic-exp",
            proof: &proof,
            context: VerificationContext::InboundTopicPublication {
                deployment: &topic_binding.deployment,
                tenant: &topic_binding.tenant,
                topic: &topic,
            },
        })
        .await,
        Err(VerificationFailure::Stale(_))
    ));
    Ok(())
}

#[tokio::test]
async fn wire_canonicality_trailing_bytes_unsorted_sets_empty_scopes_and_siger_high_s()
-> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Secp256r1)?;
    let transcript = fixture.transcript(GrantScenario::Permitted)?;
    let caller = fixture.open_provider(IdentityRole::Caller)?;
    let host = fixture.open_provider(IdentityRole::Host)?;

    // Siger verfer-stripping canonical roundtrip.
    let req_proof = caller
        .protect(ProtectionInput {
            protected: &transcript.request,
            subject: ProofSubject::Request(&transcript.binding),
        })
        .await?;
    let decoded_req = decode_proof_envelope(&req_proof)?;
    assert_eq!(encode_proof_envelope(&decoded_req)?, req_proof.as_ref());

    // Trailing byte rejection on decode and verify.
    let mut trailing = req_proof.to_vec();
    trailing.push(0xAA);
    assert!(matches!(
        decode_proof_envelope(&trailing),
        Err(SeloIdentityError::TrailingBytes)
    ));
    assert!(matches!(
        host.verify(VerificationInput {
            protected: &transcript.request,
            proof: &trailing,
            context: VerificationContext::InboundRequest {
                deployment: &transcript.binding.deployment,
            },
        })
        .await,
        Err(VerificationFailure::Invalid(InvalidEvidence::Proof(_)))
    ));

    // Indexed P-256 high-S rejection on from_siger and end-to-end decode_proof_envelope.
    let p256_t = make_keypair(
        KeyAlgorithm::Secp256r1,
        KeyTransferability::Transferable,
        0x91,
    )?;
    let low_siger = p256_t.sign_indexed(b"indexed-msg", 0, None)?;
    let low_sig = P256Signature::from_slice(low_siger.raw())?;
    let high_sig = P256Signature::from_scalars(*low_sig.r(), -*low_sig.s())?;
    let high_siger = Siger::new(
        IndexerBuilder::new()
            .with_code(IndexedSigCode::ECDSA256r1Crt)
            .with_index(0)?
            .with_raw(high_sig.to_bytes().to_vec())?,
    );
    assert!(matches!(
        ProofSignature::from_siger(&high_siger),
        Err(SeloIdentityError::HighSNotAllowed)
    ));
    let mut high_s_wire = req_proof.to_vec();
    if let ProofSignature::Indexed(ref low_req_siger) = decoded_req.signature {
        let low_b = low_req_siger.to_qb64();
        let req_p = P256Signature::from_slice(low_req_siger.raw())?;
        let req_high = P256Signature::from_scalars(*req_p.r(), -*req_p.s())?;
        let req_high_siger = Siger::new(
            IndexerBuilder::new()
                .with_code(IndexedSigCode::ECDSA256r1Crt)
                .with_index(0)?
                .with_raw(req_high.to_bytes().to_vec())?,
        );
        let high_b = req_high_siger.to_qb64();
        assert_eq!(low_b.len(), high_b.len());
        let start = high_s_wire.len() - low_b.len();
        high_s_wire[start..].copy_from_slice(high_b.as_bytes());
        assert!(matches!(
            decode_proof_envelope(&high_s_wire),
            Err(SeloIdentityError::HighSNotAllowed)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn wire_rejects_mismatched_class_empty_scopes_and_unsorted_scopes() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Secp256r1)?;
    let transcript = fixture.transcript(GrantScenario::Permitted)?;
    let caller = fixture.open_provider(IdentityRole::Caller)?;
    let p256_t = make_keypair(
        KeyAlgorithm::Secp256r1,
        KeyTransferability::Transferable,
        0x91,
    )?;
    let req_proof = caller
        .protect(ProtectionInput {
            protected: &transcript.request,
            subject: ProofSubject::Request(&transcript.binding),
        })
        .await?;
    let decoded_req = decode_proof_envelope(&req_proof)?;

    // Mismatched (non-transferable signer, Indexed Siger) rejected by encode.
    let mut bad_class = decoded_req.clone();
    bad_class.signer = PrincipalAid::from(transcript.binding.target.node.clone());
    assert!(matches!(
        encode_proof_envelope(&bad_class),
        Err(SeloIdentityError::NonCanonicalSignature)
    ));

    // Empty scopes rejected by SignedDelegationGrant::sign and encode.
    let empty_grant = DelegationGrant {
        id: "EGZpeHR1cmUtcGFyZW50AAAAAAAAAAAAAAAAAAAAAAAA".parse()?,
        deployment: transcript.binding.deployment.clone(),
        parent: GrantParent::Root,
        issuer: transcript.binding.caller.principal.clone(),
        subject: transcript.binding.grant_issuer.clone(),
        issuer_revision: 1,
        expires_at: GRANT_EXPIRY,
        scopes: BTreeSet::new(),
    };
    assert!(matches!(
        SignedDelegationGrant::sign(empty_grant, &p256_t, Some(0)),
        Err(SeloIdentityError::WireDecode { .. })
    ));

    // Malformed InfraNodeAid returns InvalidIdentifier (not UnsupportedInfraKey).
    assert_eq!(InfraNodeAid::parse(""), Err(RoleIdentifierError::Malformed));
    assert_eq!(
        InfraNodeAid::parse("!!!"),
        Err(RoleIdentifierError::Malformed)
    );

    // Unsorted scopes inside encoded proof bytes rejected on decode.
    let mut unsorted = decoded_req;
    if let ProofEnvelopeBody::Request {
        ref mut delegation, ..
    } = unsorted.proof
    {
        let mut s2 = transcript.binding.scope.clone();
        s2.operation.name = name("Zebra")?;
        delegation[0].scopes.insert(s2);
    }
    let mut enc = encode_proof_envelope(&unsorted)?;
    let needle = b"Zebra";
    // Flip "Zebra" -> "Aebra" so the second scope in delegation[0] sorts before "Read".
    if let Some(pos) = enc.windows(needle.len()).position(|w| w == needle) {
        enc[pos] = b'A';
        assert!(matches!(
            decode_proof_envelope(&enc),
            Err(SeloIdentityError::WireDecode { .. })
        ));
    } else {
        return Err("expected 'Zebra' scope inside encoded envelope".into());
    }
    Ok(())
}

#[tokio::test]
async fn forward_non_last_hop_and_spliced_delegation_leaf_are_rejected() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let mut binding = fixture.transcript(GrantScenario::Permitted)?.binding;
    let gw_a = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0xA1,
    )?;
    let gw_b = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0xA2,
    )?;
    let infra_a = bootstrap_infra_node_aid(&gw_a)?;
    let infra_b = bootstrap_infra_node_aid(&gw_b)?;
    {
        let mut state = lock_state(&fixture.state)?;
        state.trusted_infra_roots.insert(infra_a.clone());
        state.trusted_infra_roots.insert(infra_b.clone());
    }
    let hops = vec![
        bombay::ports::identity::ForwardingHop {
            gateway: infra_mesh_node(&infra_a)?,
            runtime: name("gw-a-rt")?,
        },
        bombay::ports::identity::ForwardingHop {
            gateway: infra_mesh_node(&infra_b)?,
            runtime: name("gw-b-rt")?,
        },
    ];
    binding.forwarding = Some(ForwardingProvenance::new(
        hops,
        bombay::ports::identity::ForwardingLimits { max_hops: TWO },
    )?);
    let gw_a_provider = SeloIdentityProvider::new(
        PrincipalAid::from(infra_mesh_node(&infra_a)?),
        gw_a,
        None,
        SharedKeyDirectory {
            state: Arc::clone(&fixture.state),
        },
        Arc::new(StaticDelegationSource::empty()),
        PROOF_TTL,
    )?;
    // Two intermediate gateways exceed ForwardingLimits::two_hop().
    assert!(matches!(
        gw_a_provider
            .protect(ProtectionInput {
                protected: b"fwd",
                subject: ProofSubject::Forward(&binding),
            })
            .await,
        Err(SeloIdentityError::InvalidForwardingProvenance {
            refusal: ForwardingRefusal::TooDeep
        })
    ));
    // Valid single gateway hop for infra_b signed by infra_a fails SignerRoleMismatch.
    binding.forwarding = Some(ForwardingProvenance::single_hop(
        infra_mesh_node(&infra_b)?,
        name("gw-b-rt")?,
    ));
    assert!(matches!(
        gw_a_provider
            .protect(ProtectionInput {
                protected: b"fwd",
                subject: ProofSubject::Forward(&binding),
            })
            .await,
        Err(SeloIdentityError::SignerRoleMismatch)
    ));
    Ok(())
}

#[tokio::test]
async fn spliced_delegation_leaf_revision_is_rejected() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let transcript = fixture.transcript(GrantScenario::Permitted)?;
    let caller = fixture.open_provider(IdentityRole::Caller)?;
    let host = fixture.open_provider(IdentityRole::Host)?;
    let caller_key = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::Transferable,
        0x11,
    )?;
    let req_proof = caller
        .protect(ProtectionInput {
            protected: &transcript.request,
            subject: ProofSubject::Request(&transcript.binding),
        })
        .await?;
    let mut spliced = decode_proof_envelope(&req_proof)?;
    if let ProofEnvelopeBody::Request {
        ref mut binding, ..
    } = spliced.proof
    {
        binding.authority_revision = 999;
    }
    let spliced_bytes = resign_envelope(
        &caller_key,
        &spliced.signer,
        spliced.proof,
        &transcript.request,
    )?;
    assert!(matches!(
        host.verify(VerificationInput {
            protected: &transcript.request,
            proof: &spliced_bytes,
            context: VerificationContext::InboundRequest {
                deployment: &transcript.binding.deployment,
            },
        })
        .await,
        Err(VerificationFailure::Invalid(InvalidEvidence::Binding))
    ));
    Ok(())
}

fn conformance_config(
    wire_limits: json::Limits,
) -> Result<SeloMeshConfig, Box<dyn std::error::Error>> {
    Ok(SeloMeshConfig {
        deployment: name("selo-conformance")?,
        tenant: name("selo-tenant")?,
        network: dummy_network(),
        discovery_epoch: DiscoveryEpoch::Volatile,
        discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("ttl")?,
        proof_ttl_ticks: NonZeroU64::new(50).ok_or("pttl")?,
        wire_limits,
    })
}

#[test]
fn selo_mesh_identity_fail_closed_clock_freshness_limits_and_static_source() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let host_key = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0x22,
    )?;
    let infra = bootstrap_infra_node_aid(&host_key)?;
    let trusted = BTreeSet::from([infra.clone()]);

    // `json::Limits::standard()` cannot carry a full frame batch.
    let bad_cfg = conformance_config(json::Limits::standard())?;
    assert!(matches!(
        SeloMeshIdentity::bootstrap_infra(
            make_keypair(
                KeyAlgorithm::Ed25519,
                KeyTransferability::NonTransferable,
                0x22
            )?,
            SharedKeyDirectory {
                state: Arc::clone(&fixture.state),
            },
            Arc::new(StaticDelegationSource::empty()),
            TestMeshAuthority {
                inbound: InboundPolicy::Admit,
                delegation: None,
            },
            bad_cfg,
            &trusted,
        ),
        Err(SeloIdentityError::WireLimitOutOfRange {
            limit: WireLimit::InputBytes,
            configured: 8_192,
            floor: 327_680,
            ceiling: 524_288,
        })
    ));

    // When directory is Unavailable, authority_time fails closed to u64::MAX and
    // advertisement_expires_at fails closed to 0.
    let mesh = SeloMeshIdentity::bootstrap_infra(
        host_key,
        SharedKeyDirectory {
            state: Arc::clone(&fixture.state),
        },
        Arc::new(StaticDelegationSource::empty()),
        TestMeshAuthority {
            inbound: InboundPolicy::Admit,
            delegation: None,
        },
        conformance_config(HIGH_ASSURANCE_MESH_WIRE_LIMITS)?,
        &trusted,
    )?;
    fixture.verification(VerificationChange::Unavailable)?;
    assert_eq!(mesh.authority_time(), AuthorityTime(u64::MAX));
    assert_eq!(mesh.advertisement_expires_at(), AuthorityTime(0));
    fixture.verification(VerificationChange::Restore)?;

    // Stale claims and mismatched subject refused even when TestMeshAuthority allows.
    let state = lock_state(&fixture.state)?;
    let binding = state.binding(GrantScenario::Permitted).clone();
    let grants = state.signed_delegation(&binding)?;
    drop(state);

    let static_src = StaticDelegationSource::new(grants.clone());
    assert_eq!(
        static_src.grant_issuer(&binding.target.node, &binding.scope.protocol),
        Some(binding.grant_issuer.clone())
    );
    assert_eq!(
        static_src.authority_revision(&binding.target.node, &binding.scope.protocol),
        Some(binding.authority_revision)
    );

    let wrong_subject_claims = EvidenceClaims {
        epoch: VerificationEpoch(1),
        expires_at: AuthorityTime(60),
        proof: ProofEvidence::Reply(binding.clone()),
    };
    assert_eq!(
        mesh.authorize_inbound(&wrong_subject_claims, &binding),
        Err(AuthorizationDenial::Forbidden)
    );
    let stale_req_claims = EvidenceClaims {
        epoch: VerificationEpoch(99),
        expires_at: AuthorityTime(60),
        proof: ProofEvidence::Request {
            binding: binding.clone(),
            delegation: lock_state(&fixture.state)?
                .unsigned_delegation(&binding)
                .map_err(|err| format!("{err:?}"))?,
        },
    };
    assert_eq!(
        mesh.authorize_inbound(&stale_req_claims, &binding),
        Err(AuthorizationDenial::Forbidden)
    );
    Ok(())
}

#[test]
fn verified_kel_directory_checks_pin_non_transferable_and_delegator_registration() -> TestOutcome {
    let mut dir = VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        BTreeSet::new(),
        VerificationEpoch(1),
        AuthorityTime(1),
    );
    let infra = bootstrap_infra_node_aid(&make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0xB1,
    )?)?;
    assert_eq!(dir.infra_trust(&infra)?, InfraTrustStatus::Untrusted);
    dir.pin_infra_root(infra.clone());
    assert_eq!(dir.infra_trust(&infra)?, InfraTrustStatus::Trusted);

    // Unregistered delegator rejected by register_delegated_kel.
    let mut seed = [0xB2u8; 32];
    let mut custody =
        SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let delegator_kel = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(icp.inception_frame.as_bytes())?;
    assert!(matches!(
        dir.register_delegated_kel(icp.inception_frame.as_bytes(), &delegator_kel),
        Err(KeyLookupError::UnknownAid)
    ));

    // Register delegator at sn=0, then pass rotated sn=1 delegator -> Stale (not InvalidKel).
    dir.register_kel(icp.inception_frame.as_bytes())?;
    let mut controller = icp.controller;
    let pending = prepare_rotation(
        &mut controller,
        &mut custody,
        &delegator_kel,
        &RotationPlan::new(RotationCommandId::new([0xB3u8; 16])?, KeyAlgorithm::Ed25519),
    )?;
    let mut rotated_bytes = icp.inception_frame.as_bytes().to_vec();
    rotated_bytes.extend_from_slice(pending.rotation_frame().as_bytes());
    let rotated_kel =
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&rotated_bytes)?;
    assert!(matches!(
        dir.register_delegated_kel(icp.inception_frame.as_bytes(), &rotated_kel),
        Err(KeyLookupError::Stale { .. })
    ));

    // Advance directory to sn=1, then pass stale sn=0 delegator -> KelRollback.
    dir.register_kel(&rotated_bytes)?;
    assert!(matches!(
        dir.register_delegated_kel(icp.inception_frame.as_bytes(), &delegator_kel),
        Err(KeyLookupError::KelRollback {
            current: 1,
            candidate: 0,
        })
    ));
    Ok(())
}

struct CappedTopicDelegationSource(AuthorityTime);

impl DelegationSource for CappedTopicDelegationSource {
    fn delegation_for(
        &self,
        _binding: &RequestBinding,
    ) -> Result<Vec<SignedDelegationGrant>, SeloIdentityError> {
        Ok(Vec::new())
    }

    fn topic_publication_expires_at(&self, _topic: &TopicName) -> Option<AuthorityTime> {
        Some(self.0)
    }
}

#[test]
fn topic_publication_expires_at_is_clamped_to_delegation_cap() -> TestOutcome {
    let host_key = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0xC1,
    )?;
    let infra = bootstrap_infra_node_aid(&host_key)?;
    let trusted = BTreeSet::from([infra]);
    let dir = Arc::new(VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        trusted.clone(),
        VerificationEpoch(1),
        AuthorityTime(10),
    ));
    let mesh = SeloMeshIdentity::bootstrap_infra(
        host_key,
        dir,
        Arc::new(CappedTopicDelegationSource(AuthorityTime(25))),
        TestMeshAuthority {
            inbound: InboundPolicy::Admit,
            delegation: None,
        },
        SeloMeshConfig {
            deployment: name("selo-prod")?,
            tenant: name("selo-tenant")?,
            network: dummy_network(),
            discovery_epoch: DiscoveryEpoch::Volatile,
            discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("ttl")?,
            proof_ttl_ticks: NonZeroU64::new(50).ok_or("pttl")?,
            wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
        },
        &trusted,
    )?;
    let topic = TopicName::try_from("capped/topic")?;
    assert_eq!(mesh.advertisement_expires_at(), AuthorityTime(60));
    assert_eq!(mesh.topic_publication_expires_at(&topic), AuthorityTime(25));
    Ok(())
}

#[test]
fn verified_kel_directory_rejects_multisig_golden_kel() {
    let mut dir = VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        BTreeSet::new(),
        VerificationEpoch(1),
        AuthorityTime(1),
    );
    let multisig_icp = include_bytes!("../../verify/tests/corpus/multisig-icp-full.cesr");
    assert!(matches!(
        dir.register_kel(multisig_icp),
        Err(KeyLookupError::UnsupportedMultisigThreshold)
    ));
}

type HostMesh = SeloMeshIdentity<
    SoftwareKeyPair,
    SharedKeyDirectory,
    Arc<StaticDelegationSource>,
    TestMeshAuthority,
>;

/// The conformance host as a mesh identity whose deployment reports `delegation`.
fn conformance_host_mesh(
    fixture: &SeloConformanceFixture,
    delegation: RootedDelegation,
) -> Result<HostMesh, Box<dyn std::error::Error>> {
    let host_key = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0x22,
    )?;
    let trusted = BTreeSet::from([bootstrap_infra_node_aid(&host_key)?]);
    Ok(SeloMeshIdentity::bootstrap_infra(
        host_key,
        SharedKeyDirectory {
            state: Arc::clone(&fixture.state),
        },
        Arc::new(StaticDelegationSource::empty()),
        TestMeshAuthority {
            inbound: InboundPolicy::Admit,
            delegation: Some(delegation),
        },
        SeloMeshConfig {
            deployment: name("selo-conformance")?,
            tenant: name("selo-tenant")?,
            network: dummy_network(),
            discovery_epoch: DiscoveryEpoch::Volatile,
            discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("ttl")?,
            proof_ttl_ticks: PROOF_TTL,
            wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
        },
        &trusted,
    )?)
}

#[tokio::test]
async fn host_mesh_admits_a_signed_request_only_while_its_delegation_holds() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let caller = fixture.open_provider(IdentityRole::Caller)?;
    let permitted = fixture.transcript(GrantScenario::Permitted)?;
    let excluded = fixture.transcript(GrantScenario::OperationExcluded)?;
    let broker = permitted.binding.grant_issuer.clone();
    let mut revoked = RootedDelegation::conformance(&permitted.binding);
    revoked
        .issuers
        .insert(broker.clone(), IssuerAuthority::Revoked);
    let mut rotated = RootedDelegation::conformance(&permitted.binding);
    rotated.issuers.insert(
        broker,
        IssuerAuthority::Active {
            revision: BROKER_REVISION + 1,
        },
    );

    for (delegation, transcript, outcome) in [
        (
            RootedDelegation::conformance(&permitted.binding),
            &permitted,
            Ok(()),
        ),
        (
            RootedDelegation::conformance(&permitted.binding),
            &excluded,
            Err(AuthorizationDenial::Forbidden),
        ),
        (revoked, &permitted, Err(AuthorizationDenial::Forbidden)),
        (rotated, &permitted, Err(AuthorizationDenial::Forbidden)),
    ] {
        let mesh = conformance_host_mesh(&fixture, delegation)?;
        let proof = caller
            .protect(ProtectionInput {
                protected: &transcript.request,
                subject: ProofSubject::Request(&transcript.binding),
            })
            .await?;
        let claims = mesh
            .verify(VerificationInput {
                protected: &transcript.request,
                proof: &proof,
                context: VerificationContext::InboundRequest {
                    deployment: &transcript.binding.deployment,
                },
            })
            .await
            .map_err(|failure| format!("signed request did not verify: {failure:?}"))?;
        assert_eq!(
            mesh.authorize_inbound(&claims, &transcript.binding),
            outcome
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_fresh_envelope_over_an_expired_grant_is_stale() -> TestOutcome {
    let fixture = SeloConformanceFixture::new(KeyAlgorithm::Ed25519)?;
    let transcript = fixture.transcript(GrantScenario::Permitted)?;
    let caller = fixture.open_provider(IdentityRole::Caller)?;
    let host = fixture.open_provider(IdentityRole::Host)?;
    let caller_key = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::Transferable,
        0x11,
    )?;
    let request = ProtectionInput {
        protected: &transcript.request,
        subject: ProofSubject::Request(&transcript.binding),
    };
    let context = VerificationContext::InboundRequest {
        deployment: &transcript.binding.deployment,
    };

    // Signed at tick 1 with a 39-tick proof lifetime, yet the claims end with the grants.
    let honest = caller.protect(request).await?;
    fixture.authority(AuthorityChange::Advance(AuthorityTime(31)))?;
    let claims = host
        .verify(VerificationInput {
            protected: &transcript.request,
            proof: &honest,
            context,
        })
        .await
        .map_err(|failure| format!("honest request did not verify: {failure:?}"))?;
    assert_eq!(claims.expires_at, GRANT_EXPIRY);

    // At the grants' expiry the caller signs the same chain into an envelope good to tick 40.
    fixture.authority(AuthorityChange::Advance(GRANT_EXPIRY))?;
    let envelope = decode_proof_envelope(&honest)?;
    let fresh = resign_envelope(
        &caller_key,
        &envelope.signer,
        envelope.proof,
        &transcript.request,
    )?;
    assert_eq!(decode_proof_envelope(&fresh)?.expires_at, AuthorityTime(40));
    assert!(matches!(
        host.verify(VerificationInput {
            protected: &transcript.request,
            proof: &fresh,
            context,
        })
        .await,
        Err(VerificationFailure::Stale(Some(
            SeloIdentityError::ProofStale
        )))
    ));
    assert!(matches!(
        caller.protect(request).await,
        Err(SeloIdentityError::ProofStale)
    ));
    Ok(())
}

fn simple_request_binding(
    caller_principal: &PrincipalAid,
    host_infra: &InfraNodeAid,
    deployment: &str,
    runtime: &str,
) -> Result<RequestBinding, Box<dyn std::error::Error>> {
    Ok(RequestBinding {
        caller: CallerSession {
            principal: caller_principal.clone(),
            runtime: name(runtime)?,
        },
        deployment: name(deployment)?,
        scope: RequestScope {
            tenant: name("selo-tenant")?,
            actor: ScopedActorId {
                controller: caller_principal.clone(),
                name: name("witness")?,
            },
            protocol: name("witness-v1")?,
            operation: Operation {
                name: name("submit_event")?,
                permission: OperationPermission::Send,
            },
        },
        target: ActorHost {
            node: infra_mesh_node(host_infra)?,
            runtime: name("selo-test-host")?,
            generation: 1,
        },
        sequence: 1,
        grant_issuer: caller_principal.clone(),
        authority_revision: 1,
        forwarding: None,
    })
}

#[tokio::test]
async fn pq_mldsa65_transferable_controller_proof_and_delegation_roundtrip() -> TestOutcome {
    let mut caller_seed = [0x91u8; 32];
    let caller_custody = SoftwareCustody::from_seed(
        KeyAlgorithm::MlDsa65,
        SecretSeed::from_bytes(&mut caller_seed)?,
    )?;
    let icp = incept(
        &caller_custody,
        &InceptionConfig::from_custody(&caller_custody)?,
    )?;

    let host_key = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0x92,
    )?;
    let host_infra = bootstrap_infra_node_aid(&host_key)?;
    let mut dir = VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        BTreeSet::from([host_infra.clone()]),
        VerificationEpoch(1),
        AuthorityTime(10),
    );
    let caller_principal = dir.register_kel(icp.inception_frame.as_bytes())?;
    let dir = Arc::new(dir);

    let binding = simple_request_binding(&caller_principal, &host_infra, "selo-pq", "selo-pq-rt")?;
    let host_principal = PrincipalAid::from(infra_mesh_node(&host_infra)?);
    let binding = RequestBinding {
        grant_issuer: host_principal.clone(),
        ..binding
    };
    let grant = DelegationGrant {
        id: "EGZpeHR1cmUtcHFncmFudAAAAAAAAAAAAAAAAAAAAAAA".parse()?,
        deployment: binding.deployment.clone(),
        parent: GrantParent::Root,
        issuer: host_principal.clone(),
        subject: caller_principal.clone(),
        issuer_revision: 1,
        expires_at: AuthorityTime(100),
        scopes: BTreeSet::from([binding.scope.clone()]),
    };
    let signed_grant = SignedDelegationGrant::sign(grant, &host_key, None)?;
    let caller = SeloIdentityProvider::new(
        caller_principal,
        caller_custody,
        Some(0),
        Arc::clone(&dir),
        StaticDelegationSource::new(vec![signed_grant]),
        PROOF_TTL,
    )?;
    let host = SeloIdentityProvider::new(
        host_principal,
        host_key,
        None,
        dir,
        StaticDelegationSource::empty(),
        PROOF_TTL,
    )?;

    let payload = b"pq-protected-request";
    let proof = caller
        .protect(ProtectionInput {
            protected: payload,
            subject: ProofSubject::Request(&binding),
        })
        .await?;
    let claims = host
        .verify(VerificationInput {
            protected: payload,
            proof: &proof,
            context: VerificationContext::InboundRequest {
                deployment: &binding.deployment,
            },
        })
        .await
        .map_err(|err| format!("ML-DSA-65 proof verification failed: {err:?}"))?;
    let ProofEvidence::Request {
        binding: verified_binding,
        delegation,
    } = &claims.proof
    else {
        return Err(format!("expected Request proof, got {:?}", claims.proof).into());
    };
    assert_eq!(verified_binding.caller, binding.caller);
    assert_eq!(delegation.grants().len(), 1);
    Ok(())
}

struct MismatchTrackingDirectory {
    inner: VerifiedKelDirectory,
    mismatches: Arc<Mutex<Vec<PrincipalAid>>>,
}

impl KeyDirectory for MismatchTrackingDirectory {
    fn current_epoch(&self) -> Result<VerificationEpoch, KeyLookupError> {
        self.inner.current_epoch()
    }

    fn current_time(&self) -> Result<AuthorityTime, KeyLookupError> {
        self.inner.current_time()
    }

    fn infra_trust(&self, aid: &InfraNodeAid) -> Result<InfraTrustStatus, KeyLookupError> {
        self.inner.infra_trust(aid)
    }

    fn lookup_key_authority(
        &self,
        aid: &PrincipalAid,
    ) -> Result<ResolvedKeyAuthority, KeyLookupError> {
        self.inner.lookup_key_authority(aid)
    }

    fn on_signature_mismatch(&self, aid: &PrincipalAid) {
        if let Ok(mut list) = self.mismatches.lock() {
            list.push(aid.clone());
        }
    }
}

fn prepare_rotated_caller_custody() -> Result<(SoftwareCustody, Vec<u8>), Box<dyn std::error::Error>>
{
    let mut caller_seed = [0xA1u8; 32];
    let mut caller_custody = SoftwareCustody::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut caller_seed)?,
    )?;
    let mut icp = incept(
        &caller_custody,
        &InceptionConfig::from_custody(&caller_custody)?,
    )?;
    let verifier = Verifier::new(VerificationPolicy::standard());
    let kel_v0 = verifier.verify_kel_stream(icp.inception_frame.as_bytes())?;
    let cmd_id = RotationCommandId::new([0xA3u8; 16])?;
    let pending = prepare_rotation(
        &mut icp.controller,
        &mut caller_custody,
        &kel_v0,
        &RotationPlan::new(cmd_id, KeyAlgorithm::Ed25519),
    )?;
    let rotated_stream = [
        icp.inception_frame.as_bytes(),
        pending.rotation_frame().as_bytes(),
    ]
    .concat();
    let rotated_kel =
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&rotated_stream)?;
    let _finalized = finalize_rotation(
        &mut icp.controller,
        &mut caller_custody,
        &rotated_kel,
        cmd_id,
    )?;
    Ok((caller_custody, icp.inception_frame.as_bytes().to_vec()))
}

#[tokio::test]
async fn signature_mismatch_triggers_key_directory_refresh_hook() -> TestOutcome {
    let (caller_custody, icp_bytes) = prepare_rotated_caller_custody()?;
    let host_key = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0xA2,
    )?;
    let host_infra = bootstrap_infra_node_aid(&host_key)?;
    let mut inner = VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        BTreeSet::from([host_infra.clone()]),
        VerificationEpoch(1),
        AuthorityTime(10),
    );
    let caller_principal = inner.register_kel(&icp_bytes)?;
    let mismatches = Arc::new(Mutex::new(Vec::new()));
    let tracked = Arc::new(MismatchTrackingDirectory {
        inner,
        mismatches: Arc::clone(&mismatches),
    });

    let host_principal = PrincipalAid::from(infra_mesh_node(&host_infra)?);
    let binding = RequestBinding {
        grant_issuer: host_principal.clone(),
        ..simple_request_binding(
            &caller_principal,
            &host_infra,
            "selo-stale",
            "selo-stale-caller",
        )?
    };
    let grant = DelegationGrant {
        id: "EGZpeHR1cmUtc3RhbGVncmFudAAAAAAAAAAAAAAAAAAA".parse()?,
        deployment: binding.deployment.clone(),
        parent: GrantParent::Root,
        issuer: host_principal.clone(),
        subject: caller_principal.clone(),
        issuer_revision: 1,
        expires_at: AuthorityTime(100),
        scopes: BTreeSet::from([binding.scope.clone()]),
    };
    let signed_grant = SignedDelegationGrant::sign(grant, &host_key, None)?;
    let caller = SeloIdentityProvider::new(
        caller_principal.clone(),
        caller_custody,
        Some(0),
        Arc::clone(&tracked),
        StaticDelegationSource::new(vec![signed_grant]),
        PROOF_TTL,
    )?;
    let host = SeloIdentityProvider::new(
        host_principal,
        host_key,
        None,
        tracked,
        StaticDelegationSource::empty(),
        PROOF_TTL,
    )?;

    let proof = caller
        .protect(ProtectionInput {
            protected: b"rotated-key-payload",
            subject: ProofSubject::Request(&binding),
        })
        .await?;
    let result = host
        .verify(VerificationInput {
            protected: b"rotated-key-payload",
            proof: &proof,
            context: VerificationContext::InboundRequest {
                deployment: &binding.deployment,
            },
        })
        .await;
    assert!(matches!(result, Err(VerificationFailure::Invalid(_))));
    let recorded = mismatches
        .lock()
        .map_err(|_poison| "lock poisoned")?
        .clone();
    assert_eq!(recorded, vec![caller_principal]);
    Ok(())
}
