//! Topic subscription policy (`BA-6`): a closed topic set, explicit per-topic subscriber
//! grants, and fail-closed denial on both the `IdentityPort` and `MeshIdentity` surfaces.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use bombay::ports::identity::{
    AuthorityTime, AuthorizationDenial, CallerSession, DiscoveryEpoch, EvidenceClaims,
    IdentityPort, PrincipalAid, RequestBinding, RuntimeSessionId, TopicName, VerificationEpoch,
};
use bombay::remote::{
    ConnectionEndpoints, CredentialSource, MeshIdentity, Network, OwnedResponderAuthority,
};
use selo_bombay::{
    HIGH_ASSURANCE_MESH_WIRE_LIMITS, InfraTrustStatus, KeyDirectory, KeyLookupError, MeshAuthority,
    RELAY_WAKE_SIGNAL_TOPIC, ResolvedKeyAuthority, SeloMeshConfig, SeloMeshIdentity, SeloTopic,
    StaticDelegationSource, TopicSubscriberStatus, VerifiedKelDirectory, WITNESS_RECEIPTED_TOPIC,
    bootstrap_infra_node_aid, infra_mesh_node,
};
use selo_core::{InfraNodeAid, KeyAlgorithm, KeyTransferability, SecretSeed, SoftwareKeyPair};
use selo_verify::{VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

const HOST_SEED: u8 = 0x11;
const PUSH_SEED: u8 = 0x22;
const STRANGER_SEED: u8 = 0x33;

struct RefusingAuthority;

impl MeshAuthority for RefusingAuthority {
    fn responder_authority(&self, _request: &RequestBinding) -> Option<OwnedResponderAuthority> {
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
    lookup: SubscriberLookup,
}

impl KeyDirectory for ScriptedDirectory {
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

    fn topic_subscriber(
        &self,
        _topic: SeloTopic,
        _subscriber: &PrincipalAid,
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

fn infra_principal(seed_byte: u8) -> Result<PrincipalAid, Box<dyn std::error::Error>> {
    let infra = bootstrap_infra_node_aid(&infra_keypair(seed_byte)?)?;
    Ok(PrincipalAid::from(infra_mesh_node(&infra)?))
}

fn session(principal: PrincipalAid) -> Result<CallerSession, Box<dyn std::error::Error>> {
    let runtime = RuntimeSessionId::try_from(Box::<str>::from("subscriber-runtime"))
        .map_err(|err| format!("invalid runtime session id: {err:?}"))?;
    Ok(CallerSession { principal, runtime })
}

fn mesh_config() -> Result<SeloMeshConfig, Box<dyn std::error::Error>> {
    Ok(SeloMeshConfig {
        deployment: Box::<str>::from("selo-topics")
            .try_into()
            .map_err(|err| format!("invalid deployment: {err:?}"))?,
        tenant: Box::<str>::from("selo-tenant")
            .try_into()
            .map_err(|err| format!("invalid tenant: {err:?}"))?,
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
        proof_ttl_ticks: NonZeroU64::new(50).ok_or("proof ttl")?,
        wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
    })
}

fn host_identity<D: KeyDirectory>(
    directory: D,
) -> Result<
    SeloMeshIdentity<SoftwareKeyPair, D, StaticDelegationSource, RefusingAuthority>,
    Box<dyn std::error::Error>,
> {
    let host_key = infra_keypair(HOST_SEED)?;
    let trusted = BTreeSet::from([bootstrap_infra_node_aid(&host_key)?]);
    Ok(SeloMeshIdentity::bootstrap_infra(
        host_key,
        directory,
        StaticDelegationSource::empty(),
        RefusingAuthority,
        mesh_config()?,
        &trusted,
    )?)
}

fn verified_directory() -> Result<VerifiedKelDirectory, Box<dyn std::error::Error>> {
    let host = bootstrap_infra_node_aid(&infra_keypair(HOST_SEED)?)?;
    Ok(VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        BTreeSet::from([host]),
        VerificationEpoch(1),
        AuthorityTime(10),
    ))
}

/// Decision of both surfaces for one subscriber and topic; they must never disagree.
fn decide<D: KeyDirectory>(
    identity: &SeloMeshIdentity<SoftwareKeyPair, D, StaticDelegationSource, RefusingAuthority>,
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
    assert_eq!(
        SeloTopic::ALL,
        [SeloTopic::WitnessReceipted, SeloTopic::RelayWakeSignal]
    );
    assert_eq!(SeloTopic::WitnessReceipted.path(), WITNESS_RECEIPTED_TOPIC);
    assert_eq!(SeloTopic::RelayWakeSignal.path(), RELAY_WAKE_SIGNAL_TOPIC);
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
    directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, push.clone());
    let identity = host_identity(directory)?;

    let wake = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    assert_eq!(decide(&identity, &session(push)?, &wake)?, Ok(()));
    Ok(())
}

#[test]
fn grant_is_scoped_to_its_topic() -> TestOutcome {
    let push = infra_principal(PUSH_SEED)?;
    let mut directory = verified_directory()?;
    directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, push.clone());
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
    let push = infra_principal(PUSH_SEED)?;
    let stranger = infra_principal(STRANGER_SEED)?;
    let mut directory = verified_directory()?;
    directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, push);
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
    let identity = host_identity(ScriptedDirectory {
        lookup: SubscriberLookup::AlwaysAuthorized,
    })?;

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
    directory.grant_topic_subscriber(SeloTopic::RelayWakeSignal, push.clone());
    directory.grant_topic_subscriber(SeloTopic::WitnessReceipted, push.clone());
    directory.revoke_topic_subscriber(SeloTopic::RelayWakeSignal, &push);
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
    let identity = host_identity(ScriptedDirectory {
        lookup: SubscriberLookup::Unavailable,
    })?;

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
    let scripted = host_identity(ScriptedDirectory {
        lookup: SubscriberLookup::TraitDefault,
    })?;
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
