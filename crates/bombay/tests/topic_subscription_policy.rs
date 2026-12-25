//! Topic policy (`BA-6`): a closed topic set whose traffic only trusted infrastructure nodes
//! publish and, under an explicit per-topic grant and a live session, subscribe to; fail-closed
//! on both the `IdentityPort` and `MeshIdentity` surfaces.

use std::collections::BTreeSet;
use std::num::NonZeroU64;
use std::sync::Arc;

use bombay::ports::identity::{
    AuthorityTime, AuthorizationDenial, CallerSession, DiscoveryEpoch, EvidenceClaims,
    IdentityNameError, IdentityPort, InvalidEvidence, NodeAid, PrincipalAid, ProofEvidence,
    ProofSubject, ProtectionInput, RequestBinding, RuntimeSessionId, ScopedActorId, TopicContract,
    TopicName, TopicPublicationBinding, TopicPublisherId, VerificationContext, VerificationEpoch,
    VerificationFailure, VerificationInput,
};
use bombay::remote::{
    ConnectionEndpoints, CredentialSource, MeshIdentity, Network, OwnedResponderAuthority,
};
use selo_bombay::{
    DelegationAuthority, HIGH_ASSURANCE_MESH_WIRE_LIMITS, InfraTrustStatus, KeyDirectory,
    KeyLookupError, MeshAuthority, REGISTRAR_CUT_TOPIC, RELAY_WAKE_SIGNAL_TOPIC,
    ResolvedKeyAuthority, SeloIdentityProvider, SeloMeshConfig, SeloMeshIdentity, SeloTopic,
    StaticDelegationSource, TEL_REVOKED_TOPIC, TopicPublicationGrant, TopicSubscriberStatus,
    VerifiedKelDirectory, VerifiedWitnessReceipted, WITNESS_RECEIPTED_TOPIC, WitnessNoticeRefusal,
    WitnessReceipted, bootstrap_infra_node_aid, device_mesh_node, infra_mesh_node,
};
use selo_core::{
    ControllerAid, DeviceNodeAid, EventSaid, InceptionConfig, InfraNodeAid, KeyAlgorithm,
    KeyTransferability, SecretSeed, SequenceNo, SoftwareCustody, SoftwareKeyPair, delegate_incept,
    incept, interact,
};
use selo_verify::{VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

const HOST_SEED: u8 = 0x11;
const PUSH_SEED: u8 = 0x22;
const STRANGER_SEED: u8 = 0x33;
const WITNESS_SEED: u8 = 0x44;
const OTHER_WITNESS_SEED: u8 = 0x45;
const UNPINNED_SEED: u8 = 0x55;
const LIVE_RUNTIME: &str = "subscriber-runtime";
const RETIRED_RUNTIME: &str = "retired-runtime";
const PROOF_TTL: NonZeroU64 = match NonZeroU64::new(50) {
    Some(value) => value,
    None => unreachable!(),
};

fn name<N: TryFrom<Box<str>, Error = IdentityNameError>>(
    value: &str,
) -> Result<N, Box<dyn std::error::Error>> {
    N::try_from(Box::from(value))
        .map_err(|err| format!("invalid test name {value}: {err:?}").into())
}

/// A deployment that serves subscriber sessions under one runtime and has retired every
/// other, and that admits every publication it is asked about.
struct LiveSessions {
    runtime: RuntimeSessionId,
}

impl LiveSessions {
    fn standard() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            runtime: name(LIVE_RUNTIME)?,
        })
    }
}

impl MeshAuthority for LiveSessions {
    fn responder_authority(&self, _request: &RequestBinding) -> Option<OwnedResponderAuthority> {
        None
    }

    fn delegation_authority(&self, _request: &RequestBinding) -> Option<DelegationAuthority> {
        None
    }

    fn authorize_inbound(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial> {
        Err(AuthorizationDenial::Forbidden)
    }

    fn authorize_inbound_publication(
        &self,
        _claims: &EvidenceClaims,
        _binding: &TopicPublicationBinding,
    ) -> Result<(), AuthorizationDenial> {
        Ok(())
    }

    fn authorize_topic_subscribe(
        &self,
        subscriber: &CallerSession,
        _topic: &TopicName,
    ) -> Result<(), AuthorizationDenial> {
        if subscriber.runtime == self.runtime {
            Ok(())
        } else {
            Err(AuthorizationDenial::Forbidden)
        }
    }
}

/// Implements only what [`MeshAuthority`] requires, so every default hook applies.
struct DefaultAuthority;

impl MeshAuthority for DefaultAuthority {
    fn responder_authority(&self, _request: &RequestBinding) -> Option<OwnedResponderAuthority> {
        None
    }

    fn delegation_authority(&self, _request: &RequestBinding) -> Option<DelegationAuthority> {
        None
    }

    fn authorize_inbound(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial> {
        Err(AuthorizationDenial::Forbidden)
    }
}

/// How a directory that is not [`VerifiedKelDirectory`] answers subscription lookups.
#[derive(Clone, Copy)]
enum SubscriberLookup {
    TraitDefault,
    Unavailable,
    AlwaysAuthorized,
}

struct ScriptedDirectory {
    trust: InfraTrustStatus,
    lookup: SubscriberLookup,
}

impl ScriptedDirectory {
    const fn trusting(lookup: SubscriberLookup) -> Self {
        Self {
            trust: InfraTrustStatus::Trusted,
            lookup,
        }
    }
}

impl KeyDirectory for ScriptedDirectory {
    fn current_epoch(&self) -> Result<VerificationEpoch, KeyLookupError> {
        Ok(VerificationEpoch(1))
    }

    fn current_time(&self) -> Result<AuthorityTime, KeyLookupError> {
        Ok(AuthorityTime(10))
    }

    fn infra_trust(&self, _aid: &InfraNodeAid) -> Result<InfraTrustStatus, KeyLookupError> {
        Ok(self.trust)
    }

    fn lookup_key_authority(
        &self,
        _aid: &PrincipalAid,
    ) -> Result<ResolvedKeyAuthority, KeyLookupError> {
        Err(KeyLookupError::UnknownAid)
    }

    fn topic_subscriber(
        &self,
        _topic: SeloTopic,
        _subscriber: &InfraNodeAid,
    ) -> Result<TopicSubscriberStatus, KeyLookupError> {
        match self.lookup {
            SubscriberLookup::TraitDefault => Ok(TopicSubscriberStatus::Unauthorized),
            SubscriberLookup::Unavailable => Err(KeyLookupError::Unavailable {
                reason: "scripted outage".to_owned(),
            }),
            SubscriberLookup::AlwaysAuthorized => Ok(TopicSubscriberStatus::Authorized),
        }
    }
}

/// A directory that implements only the required lookups, so the trait default applies.
struct MinimalDirectory;

impl KeyDirectory for MinimalDirectory {
    fn current_epoch(&self) -> Result<VerificationEpoch, KeyLookupError> {
        Ok(VerificationEpoch(1))
    }

    fn current_time(&self) -> Result<AuthorityTime, KeyLookupError> {
        Ok(AuthorityTime(10))
    }

    fn infra_trust(&self, _aid: &InfraNodeAid) -> Result<InfraTrustStatus, KeyLookupError> {
        Ok(InfraTrustStatus::Trusted)
    }

    fn lookup_key_authority(
        &self,
        _aid: &PrincipalAid,
    ) -> Result<ResolvedKeyAuthority, KeyLookupError> {
        Err(KeyLookupError::UnknownAid)
    }
}

fn infra_keypair(seed_byte: u8) -> Result<SoftwareKeyPair, Box<dyn std::error::Error>> {
    let mut seed = [seed_byte; 32];
    let secret = SecretSeed::from_bytes(&mut seed)?;
    Ok(SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        secret,
    )?)
}

fn infra_node(seed_byte: u8) -> Result<InfraNodeAid, Box<dyn std::error::Error>> {
    Ok(bootstrap_infra_node_aid(&infra_keypair(seed_byte)?)?)
}

fn infra_principal(seed_byte: u8) -> Result<PrincipalAid, Box<dyn std::error::Error>> {
    Ok(PrincipalAid::from(infra_mesh_node(&infra_node(
        seed_byte,
    )?)?))
}

/// A session of `principal` under the runtime the deployment currently serves.
fn session(principal: PrincipalAid) -> Result<CallerSession, Box<dyn std::error::Error>> {
    Ok(CallerSession {
        principal,
        runtime: name(LIVE_RUNTIME)?,
    })
}

fn mesh_config() -> Result<SeloMeshConfig, Box<dyn std::error::Error>> {
    Ok(SeloMeshConfig {
        deployment: name("selo-topics")?,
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
        discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("ttl")?,
        proof_ttl_ticks: PROOF_TTL,
        wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
    })
}

type HostIdentity<D, A> = SeloMeshIdentity<SoftwareKeyPair, D, StaticDelegationSource, A>;

fn host_identity_under<D: KeyDirectory, A: MeshAuthority>(
    directory: D,
    authority: A,
) -> Result<HostIdentity<D, A>, Box<dyn std::error::Error>> {
    let host_key = infra_keypair(HOST_SEED)?;
    let trusted = BTreeSet::from([bootstrap_infra_node_aid(&host_key)?]);
    Ok(SeloMeshIdentity::bootstrap_infra(
        host_key,
        directory,
        StaticDelegationSource::empty(),
        authority,
        mesh_config()?,
        &trusted,
    )?)
}

fn host_identity<D: KeyDirectory>(
    directory: D,
) -> Result<HostIdentity<D, LiveSessions>, Box<dyn std::error::Error>> {
    host_identity_under(directory, LiveSessions::standard()?)
}

/// A directory pinning the host, the push worker, and a stranger as infrastructure roots.
fn verified_directory() -> Result<VerifiedKelDirectory, Box<dyn std::error::Error>> {
    Ok(VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        BTreeSet::from([
            infra_node(HOST_SEED)?,
            infra_node(PUSH_SEED)?,
            infra_node(STRANGER_SEED)?,
        ]),
        VerificationEpoch(1),
        AuthorityTime(10),
    ))
}

/// Decision of both surfaces for one subscriber and topic under a deployment that serves the
/// subscriber's session; they must never disagree.
fn decide<D: KeyDirectory>(
    identity: &HostIdentity<D, LiveSessions>,
    subscriber: &CallerSession,
    topic: &TopicName,
) -> Result<Result<(), AuthorizationDenial>, Box<dyn std::error::Error>> {
    let mesh = MeshIdentity::authorize_topic_subscribe(identity, subscriber, topic);
    let port = IdentityPort::authorize_topic_subscribe(identity.provider(), subscriber, topic);
    if mesh != port {
        return Err(format!("surfaces disagree: mesh {mesh:?}, port {port:?}").into());
    }
    Ok(mesh)
}

#[test]
fn closed_topic_set_has_canonical_names() -> TestOutcome {
    assert_eq!(WITNESS_RECEIPTED_TOPIC, "selo/witness/receipted");
    assert_eq!(RELAY_WAKE_SIGNAL_TOPIC, "selo/relay/wake");
    assert_eq!(TEL_REVOKED_TOPIC, "selo/tel/revoked");
    assert_eq!(REGISTRAR_CUT_TOPIC, "selo/registrar/cut");
    assert_eq!(
        SeloTopic::ALL,
        [
            SeloTopic::WitnessReceipted,
            SeloTopic::RelayWakeSignal,
            SeloTopic::TelRevoked,
            SeloTopic::RegistrarCut,
        ]
    );
    assert_eq!(SeloTopic::WitnessReceipted.path(), WITNESS_RECEIPTED_TOPIC);
    assert_eq!(SeloTopic::RelayWakeSignal.path(), RELAY_WAKE_SIGNAL_TOPIC);
    assert_eq!(SeloTopic::TelRevoked.path(), TEL_REVOKED_TOPIC);
    assert_eq!(SeloTopic::RegistrarCut.path(), REGISTRAR_CUT_TOPIC);
    for topic in SeloTopic::ALL {
        let name = TopicName::try_from(topic)?;
        assert_eq!(name.as_str(), topic.path());
        assert_eq!(SeloTopic::classify(&name), Some(topic));
    }
    for foreign in [
        "selo/witness",
        "selo/witness/receipted/extra",
        "selo/relay/wake2",
        "selo/relay",
        "selo/tel/revoked/extra",
        "selo/registrar/cut2",
        "events/orders",
        "SELO/RELAY/WAKE",
    ] {
        assert_eq!(SeloTopic::classify(&TopicName::try_from(foreign)?), None);
    }
    Ok(())
}

#[test]
fn granted_subscriber_is_admitted_on_both_surfaces() -> TestOutcome {
    let push = infra_principal(PUSH_SEED)?;
    let mut directory = verified_directory()?;
    directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, infra_node(PUSH_SEED)?);
    let identity = host_identity(directory)?;

    let wake = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    assert_eq!(decide(&identity, &session(push)?, &wake)?, Ok(()));
    Ok(())
}

#[test]
fn grant_is_scoped_to_its_topic() -> TestOutcome {
    let push = infra_principal(PUSH_SEED)?;
    let mut directory = verified_directory()?;
    directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, infra_node(PUSH_SEED)?);
    let identity = host_identity(directory)?;

    let receipted = TopicName::try_from(SeloTopic::WitnessReceipted)?;
    assert_eq!(
        decide(&identity, &session(push)?, &receipted)?,
        Err(AuthorizationDenial::Forbidden)
    );
    Ok(())
}

#[test]
fn pinned_infra_root_without_grant_is_denied_every_topic() -> TestOutcome {
    let host = infra_principal(HOST_SEED)?;
    let identity = host_identity(verified_directory()?)?;

    for topic in SeloTopic::ALL {
        assert_eq!(
            decide(
                &identity,
                &session(host.clone())?,
                &TopicName::try_from(topic)?
            )?,
            Err(AuthorizationDenial::Forbidden)
        );
    }
    Ok(())
}

#[test]
fn ungranted_principal_is_denied_while_another_holds_the_grant() -> TestOutcome {
    let stranger = infra_principal(STRANGER_SEED)?;
    let mut directory = verified_directory()?;
    directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, infra_node(PUSH_SEED)?);
    let identity = host_identity(directory)?;

    let wake = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    assert_eq!(
        decide(&identity, &session(stranger)?, &wake)?,
        Err(AuthorizationDenial::Forbidden)
    );
    Ok(())
}

#[test]
fn topic_outside_the_closed_set_is_denied_even_when_the_directory_authorizes_everyone()
-> TestOutcome {
    let push = infra_principal(PUSH_SEED)?;
    let identity = host_identity(ScriptedDirectory::trusting(
        SubscriberLookup::AlwaysAuthorized,
    ))?;

    let wake = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    assert_eq!(decide(&identity, &session(push.clone())?, &wake)?, Ok(()));
    for foreign in [
        "events/orders",
        "selo/relay/wake/extra",
        "selo/relay",
        "selo/witness/receipted2",
    ] {
        assert_eq!(
            decide(
                &identity,
                &session(push.clone())?,
                &TopicName::try_from(foreign)?
            )?,
            Err(AuthorizationDenial::Forbidden)
        );
    }
    Ok(())
}

#[test]
fn revoked_grant_is_denied() -> TestOutcome {
    let push = infra_principal(PUSH_SEED)?;
    let mut directory = verified_directory()?;
    directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, infra_node(PUSH_SEED)?);
    directory.grant_topic_subscriber(SeloTopic::WitnessReceipted, infra_node(PUSH_SEED)?);
    directory.revoke_topic_subscriber(SeloTopic::RelayWakeSignal, &infra_node(PUSH_SEED)?);
    let identity = host_identity(directory)?;

    assert_eq!(
        decide(
            &identity,
            &session(push.clone())?,
            &TopicName::try_from(SeloTopic::RelayWakeSignal)?
        )?,
        Err(AuthorizationDenial::Forbidden)
    );
    assert_eq!(
        decide(
            &identity,
            &session(push)?,
            &TopicName::try_from(SeloTopic::WitnessReceipted)?
        )?,
        Ok(())
    );
    Ok(())
}

#[test]
fn unavailable_directory_fails_closed() -> TestOutcome {
    let push = infra_principal(PUSH_SEED)?;
    let identity = host_identity(ScriptedDirectory::trusting(SubscriberLookup::Unavailable))?;

    for topic in SeloTopic::ALL {
        assert_eq!(
            decide(
                &identity,
                &session(push.clone())?,
                &TopicName::try_from(topic)?
            )?,
            Err(AuthorizationDenial::Forbidden)
        );
    }
    Ok(())
}

#[test]
fn directory_without_a_subscriber_policy_denies_by_default() -> TestOutcome {
    let push = infra_principal(PUSH_SEED)?;
    let scripted = host_identity(ScriptedDirectory::trusting(SubscriberLookup::TraitDefault))?;
    let minimal = host_identity(MinimalDirectory)?;

    for topic in SeloTopic::ALL {
        let name = TopicName::try_from(topic)?;
        assert_eq!(
            decide(&scripted, &session(push.clone())?, &name)?,
            Err(AuthorizationDenial::Forbidden)
        );
        assert_eq!(
            decide(&minimal, &session(push.clone())?, &name)?,
            Err(AuthorizationDenial::Forbidden)
        );
    }
    Ok(())
}

/// A controller and the device it delegated to, both registered with verified key event logs.
struct RegisteredEdge {
    controller: PrincipalAid,
    device: PrincipalAid,
}

fn custody(seed_byte: u8) -> Result<SoftwareCustody, Box<dyn std::error::Error>> {
    let mut seed = [seed_byte; 32];
    Ok(SoftwareCustody::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut seed)?,
    )?)
}

fn register_controller_and_device(
    directory: &mut VerifiedKelDirectory,
) -> Result<RegisteredEdge, Box<dyn std::error::Error>> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let root_custody = custody(0x61)?;
    let mut root = incept(
        &root_custody,
        &InceptionConfig::from_custody(&root_custody)?,
    )?;
    let root_inception = verifier.verify_kel_stream(root.inception_frame.as_bytes())?;

    let device_custody = custody(0x62)?;
    let device = delegate_incept(
        root.aid.clone(),
        &device_custody,
        &InceptionConfig::from_custody(&device_custody)?,
    )?;
    let anchor = interact(
        &mut root.controller,
        &root_custody,
        &root_inception,
        vec![device.anchor_seal.clone()],
    )?;
    let mut root_stream = root.inception_frame.as_bytes().to_vec();
    root_stream.extend_from_slice(anchor.interaction_frame.as_bytes());

    let controller = directory.register_kel(&root_stream)?;
    let device = directory.register_delegated_kel(
        device.inception_frame.as_bytes(),
        &verifier.verify_kel_stream(&root_stream)?,
    )?;
    Ok(RegisteredEdge { controller, device })
}

#[test]
fn a_registered_controller_or_device_cannot_read_any_topic() -> TestOutcome {
    let mut directory = verified_directory()?;
    let edge = register_controller_and_device(&mut directory)?;
    for topic in SeloTopic::ALL {
        directory.grant_topic_subscriber(topic, infra_node(PUSH_SEED)?);
    }
    let identity = host_identity(directory)?;

    for topic in SeloTopic::ALL {
        let name = TopicName::try_from(topic)?;
        assert_eq!(
            decide(&identity, &session(infra_principal(PUSH_SEED)?)?, &name)?,
            Ok(())
        );
        for snooper in [&edge.controller, &edge.device] {
            assert_eq!(
                decide(&identity, &session(snooper.clone())?, &name)?,
                Err(AuthorizationDenial::Forbidden),
                "{snooper:?} on {topic:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_controller_or_device_is_refused_even_when_the_directory_authorizes_everyone() -> TestOutcome {
    let controller: PrincipalAid = "DGNhbGxlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".parse()?;
    let device = PrincipalAid::from(device_mesh_node(&DeviceNodeAid::parse(
        "EGhvc3QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )?)?);
    let identity = host_identity(ScriptedDirectory::trusting(
        SubscriberLookup::AlwaysAuthorized,
    ))?;

    for topic in SeloTopic::ALL {
        let name = TopicName::try_from(topic)?;
        assert_eq!(
            decide(&identity, &session(infra_principal(PUSH_SEED)?)?, &name)?,
            Ok(())
        );
        for snooper in [&controller, &device] {
            assert_eq!(
                decide(&identity, &session(snooper.clone())?, &name)?,
                Err(AuthorizationDenial::Forbidden)
            );
        }
    }
    Ok(())
}

#[test]
fn an_infrastructure_node_the_deployment_does_not_trust_is_refused_despite_a_grant() -> TestOutcome
{
    let unpinned = infra_node(UNPINNED_SEED)?;
    let mut directory = verified_directory()?;
    directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, unpinned.clone());
    assert_eq!(
        directory.topic_subscriber(SeloTopic::RelayWakeSignal, &unpinned)?,
        TopicSubscriberStatus::Unauthorized
    );
    let wake = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    assert_eq!(
        decide(
            &host_identity(directory)?,
            &session(infra_principal(UNPINNED_SEED)?)?,
            &wake
        )?,
        Err(AuthorizationDenial::Forbidden)
    );

    // A directory that answers `Authorized` for a node it does not trust is still refused.
    let untrusting = host_identity(ScriptedDirectory {
        trust: InfraTrustStatus::Untrusted,
        lookup: SubscriberLookup::AlwaysAuthorized,
    })?;
    assert_eq!(
        decide(&untrusting, &session(infra_principal(PUSH_SEED)?)?, &wake)?,
        Err(AuthorizationDenial::Forbidden)
    );
    Ok(())
}

#[test]
fn unpinning_a_subscriber_ends_its_grant_and_repinning_restores_it() -> TestOutcome {
    let push = infra_node(PUSH_SEED)?;
    let wake = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    let subscriber = session(infra_principal(PUSH_SEED)?)?;

    let mut directory = verified_directory()?;
    directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, push.clone());
    assert_eq!(
        directory.topic_subscriber(SeloTopic::RelayWakeSignal, &push)?,
        TopicSubscriberStatus::Authorized
    );
    directory.unpin_infra_root(&push);
    assert_eq!(directory.infra_trust(&push)?, InfraTrustStatus::Untrusted);
    assert_eq!(
        directory.topic_subscriber(SeloTopic::RelayWakeSignal, &push)?,
        TopicSubscriberStatus::Unauthorized
    );
    let identity = host_identity(directory)?;
    assert_eq!(
        decide(&identity, &subscriber, &wake)?,
        Err(AuthorizationDenial::Forbidden)
    );

    let mut repinned = verified_directory()?;
    repinned.grant_topic_subscriber(SeloTopic::RelayWakeSignal, push.clone());
    repinned.unpin_infra_root(&push);
    repinned.pin_infra_root(push);
    assert_eq!(
        decide(&host_identity(repinned)?, &subscriber, &wake)?,
        Ok(())
    );
    Ok(())
}

#[test]
fn a_retired_session_of_a_granted_subscriber_is_refused() -> TestOutcome {
    let mut directory = verified_directory()?;
    directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, infra_node(PUSH_SEED)?);
    let identity = host_identity(directory)?;
    let wake = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    let live = session(infra_principal(PUSH_SEED)?)?;
    let retired = CallerSession {
        principal: infra_principal(PUSH_SEED)?,
        runtime: name(RETIRED_RUNTIME)?,
    };

    assert_eq!(
        MeshIdentity::authorize_topic_subscribe(&identity, &live, &wake),
        Ok(())
    );
    assert_eq!(
        MeshIdentity::authorize_topic_subscribe(&identity, &retired, &wake),
        Err(AuthorizationDenial::Forbidden)
    );
    Ok(())
}

#[test]
fn a_deployment_that_supplies_no_session_policy_admits_no_subscriber() -> TestOutcome {
    let mut directory = verified_directory()?;
    directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, infra_node(PUSH_SEED)?);
    let identity = host_identity_under(directory, DefaultAuthority)?;
    let wake = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    let subscriber = session(infra_principal(PUSH_SEED)?)?;

    assert_eq!(
        IdentityPort::authorize_topic_subscribe(identity.provider(), &subscriber, &wake),
        Ok(())
    );
    assert_eq!(
        MeshIdentity::authorize_topic_subscribe(&identity, &subscriber, &wake),
        Err(AuthorizationDenial::Forbidden)
    );
    Ok(())
}

/// A publication on `topic` signed by `node` and published as `principal`.
fn publication(
    topic: SeloTopic,
    node: NodeAid,
    principal: PrincipalAid,
) -> Result<TopicPublicationBinding, Box<dyn std::error::Error>> {
    Ok(TopicPublicationBinding {
        deployment: name("selo-topics")?,
        tenant: name("selo-tenant")?,
        topic: TopicName::try_from(topic)?,
        contract: TopicContract::Ephemeral,
        schema_version: NonZeroU64::MIN,
        publisher: TopicPublisherId {
            node,
            principal: principal.clone(),
            runtime: name("publisher-runtime")?,
            actor: ScopedActorId {
                controller: principal.clone(),
                name: name("witness")?,
            },
        },
        epoch: DiscoveryEpoch::Volatile,
        sequence: 1,
        grant_issuer: principal,
        authority_revision: 1,
        expires_at: AuthorityTime(20),
    })
}

/// The directory grant that backs exactly `binding`.
fn grant_backing(binding: &TopicPublicationBinding) -> TopicPublicationGrant {
    TopicPublicationGrant {
        deployment: binding.deployment.clone(),
        tenant: binding.tenant.clone(),
        topic: binding.topic.clone(),
        publisher_node: binding.publisher.node.clone(),
        principal: binding.publisher.principal.clone(),
        controller: binding.publisher.actor.controller.clone(),
        grant_issuer: binding.grant_issuer.clone(),
        authority_revision: binding.authority_revision,
        expires_at: AuthorityTime(25),
    }
}

/// What the host's verifier answers for `binding` as signed by the witness node, over a
/// directory that pins `pinned` and backs `binding` with a grant.
async fn witness_publication_verdict(
    pinned: BTreeSet<InfraNodeAid>,
    binding: &TopicPublicationBinding,
) -> Result<
    Result<Arc<EvidenceClaims>, VerificationFailure<selo_bombay::SeloIdentityError>>,
    Box<dyn std::error::Error>,
> {
    let mut directory = VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        pinned,
        VerificationEpoch(1),
        AuthorityTime(10),
    );
    directory.grant_topic_authority(grant_backing(binding));
    let directory = Arc::new(directory);
    let witness = SeloIdentityProvider::new(
        PrincipalAid::from(infra_mesh_node(&infra_node(WITNESS_SEED)?)?),
        infra_keypair(WITNESS_SEED)?,
        None,
        Arc::clone(&directory),
        StaticDelegationSource::empty(),
        PROOF_TTL,
    )?;
    let proof = witness
        .protect(ProtectionInput {
            protected: b"receipt notice",
            subject: ProofSubject::TopicPublication(binding),
        })
        .await?;
    let host = host_identity(directory)?;
    Ok(IdentityPort::verify(
        host.provider(),
        VerificationInput {
            protected: b"receipt notice",
            proof: &proof,
            context: VerificationContext::InboundTopicPublication {
                deployment: &binding.deployment,
                tenant: &binding.tenant,
                topic: &binding.topic,
            },
        },
    )
    .await)
}

#[tokio::test]
async fn a_trusted_witness_publishes_on_a_selo_topic_as_itself() -> TestOutcome {
    let witness = infra_node(WITNESS_SEED)?;
    let node = infra_mesh_node(&witness)?;
    let binding = publication(
        SeloTopic::WitnessReceipted,
        node.clone(),
        PrincipalAid::from(node),
    )?;
    let pinned = BTreeSet::from([infra_node(HOST_SEED)?, witness]);

    let claims = witness_publication_verdict(pinned, &binding)
        .await?
        .map_err(|failure| format!("publication did not verify: {failure:?}"))?;
    assert_eq!(claims.proof, ProofEvidence::TopicPublication(binding));
    Ok(())
}

#[tokio::test]
async fn a_witness_cannot_publish_on_a_selo_topic_as_another_principal() -> TestOutcome {
    let witness = infra_node(WITNESS_SEED)?;
    let binding = publication(
        SeloTopic::WitnessReceipted,
        infra_mesh_node(&witness)?,
        "DGNhbGxlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".parse()?,
    )?;
    let pinned = BTreeSet::from([infra_node(HOST_SEED)?, witness]);

    assert!(matches!(
        witness_publication_verdict(pinned, &binding).await?,
        Err(VerificationFailure::Invalid(InvalidEvidence::Binding))
    ));
    Ok(())
}

/// Claims of a freshly verified publication of `binding`.
fn publication_claims(binding: &TopicPublicationBinding) -> EvidenceClaims {
    EvidenceClaims {
        epoch: VerificationEpoch(1),
        expires_at: AuthorityTime(20),
        proof: ProofEvidence::TopicPublication(binding.clone()),
    }
}

#[test]
fn only_a_trusted_infrastructure_publisher_is_delivered_on_a_selo_topic() -> TestOutcome {
    let witness = infra_mesh_node(&infra_node(WITNESS_SEED)?)?;
    let stranger = infra_mesh_node(&infra_node(UNPINNED_SEED)?)?;
    let device = device_mesh_node(&DeviceNodeAid::parse(
        "EGhvc3QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )?)?;
    let mut directory = verified_directory()?;
    directory.pin_infra_root(infra_node(WITNESS_SEED)?);
    let identity = host_identity(directory)?;

    for topic in SeloTopic::ALL {
        for (node, outcome) in [
            (&witness, Ok(())),
            (&stranger, Err(AuthorizationDenial::Forbidden)),
            (&device, Err(AuthorizationDenial::Forbidden)),
        ] {
            let binding = publication(topic, node.clone(), PrincipalAid::from(node.clone()))?;
            assert_eq!(
                identity.authorize_inbound_publication(&publication_claims(&binding), &binding),
                outcome,
                "{node:?} on {topic:?}"
            );
        }
        let impersonating = publication(
            topic,
            witness.clone(),
            "DGNhbGxlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".parse()?,
        )?;
        assert_eq!(
            identity
                .authorize_inbound_publication(&publication_claims(&impersonating), &impersonating),
            Err(AuthorizationDenial::Forbidden)
        );
    }
    Ok(())
}

#[test]
fn a_publisher_unpinned_after_its_proof_verified_is_not_delivered() -> TestOutcome {
    let witness = infra_node(WITNESS_SEED)?;
    let node = infra_mesh_node(&witness)?;
    let binding = publication(
        SeloTopic::RelayWakeSignal,
        node.clone(),
        PrincipalAid::from(node),
    )?;
    let claims = publication_claims(&binding);

    let mut directory = verified_directory()?;
    directory.pin_infra_root(witness.clone());
    assert_eq!(
        host_identity(directory)?.authorize_inbound_publication(&claims, &binding),
        Ok(())
    );

    let mut unpinned = verified_directory()?;
    unpinned.pin_infra_root(witness.clone());
    unpinned.unpin_infra_root(&witness);
    assert_eq!(
        host_identity(unpinned)?.authorize_inbound_publication(&claims, &binding),
        Err(AuthorizationDenial::Forbidden)
    );
    Ok(())
}

fn receipt_notice(witness: InfraNodeAid) -> Result<WitnessReceipted, Box<dyn std::error::Error>> {
    Ok(WitnessReceipted::new(
        ControllerAid::parse("DGNhbGxlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")?,
        SequenceNo::new(3),
        EventSaid::parse("EGhvc3QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")?,
        witness,
    ))
}

fn publisher_of(node: NodeAid) -> Result<TopicPublisherId, Box<dyn std::error::Error>> {
    Ok(publication(
        SeloTopic::WitnessReceipted,
        node.clone(),
        PrincipalAid::from(node),
    )?
    .publisher)
}

#[test]
fn a_receipt_notice_is_admitted_only_for_the_witness_that_published_it() -> TestOutcome {
    let witness = infra_node(WITNESS_SEED)?;
    let other_witness = infra_node(OTHER_WITNESS_SEED)?;
    let publisher = publisher_of(infra_mesh_node(&witness)?)?;

    let admitted = VerifiedWitnessReceipted::admit(&publisher, receipt_notice(witness.clone())?)?;
    assert_eq!(admitted.witness(), &witness);
    assert_eq!(admitted.sn(), SequenceNo::new(3));
    assert_eq!(
        admitted.aid(),
        &ControllerAid::parse("DGNhbGxlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")?
    );
    assert_eq!(
        admitted.event_said(),
        &EventSaid::parse("EGhvc3QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")?
    );

    // The publishing witness names another witness as the one that stored the receipt.
    assert_eq!(
        VerifiedWitnessReceipted::admit(&publisher, receipt_notice(other_witness)?),
        Err(WitnessNoticeRefusal::WitnessNotPublisher)
    );
    Ok(())
}

#[test]
fn a_receipt_notice_from_a_publisher_that_is_not_infrastructure_is_refused() -> TestOutcome {
    let device = device_mesh_node(&DeviceNodeAid::parse(
        "EGhvc3QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )?)?;
    assert_eq!(
        VerifiedWitnessReceipted::admit(
            &publisher_of(device)?,
            receipt_notice(infra_node(WITNESS_SEED)?)?
        ),
        Err(WitnessNoticeRefusal::PublisherNotInfrastructure)
    );
    Ok(())
}
