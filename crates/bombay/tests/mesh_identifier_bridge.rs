//! Conversion between Selo's role-branded identifiers and Bombay's mesh identifiers.
//!
//! `bombay-rs 0.20.0` builds `NodeAid` / `PrincipalAid` on `keri-events 0.6`, so the two
//! sides meet only in canonical qualified Base64 text.

use std::collections::BTreeSet;
use std::num::{NonZeroU64, NonZeroUsize};

use bombay::ports::identity::{
    AuthorityTime, AuthorizationDenial, DiscoveryEpoch, EvidenceClaims, NodeAid, PrincipalAid,
    RequestBinding, VerificationEpoch,
};
use bombay::remote::{
    ConnectionEndpoints, CredentialSource, DEFAULT_MESH_WIRE_LIMITS, MeshIdentity, MeshWireLimits,
    Network, OwnedResponderAuthority,
};
use selo_bombay::{
    HIGH_ASSURANCE_MESH_WIRE_LIMITS, MeshAidError, MeshAuthority, PrincipalRole, SeloIdentityError,
    SeloMeshConfig, SeloMeshIdentity, StaticDelegationSource, VerifiedKelDirectory,
    bootstrap_infra_node_aid, controller_mesh_principal, device_mesh_node, device_node_aid,
    infra_mesh_node, infra_node_aid, principal_role,
};
use selo_core::{
    ControllerAid, DeviceNodeAid, InfraNodeAid, KeyAlgorithm, KeyTransferability,
    RoleIdentifierError, SecretSeed, SoftwareKeyPair,
};
use selo_verify::{VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

const SELF_ADDRESSING: &str = "EGhvc3QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const TRANSFERABLE_BASIC: &str = "DGNhbGxlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const NON_TRANSFERABLE_BASIC: &str = "BGNhbGxlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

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

fn host_keypair() -> Result<SoftwareKeyPair, Box<dyn std::error::Error>> {
    let mut seed = [0x44; 32];
    Ok(SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        SecretSeed::from_bytes(&mut seed)?,
    )?)
}

type BridgeIdentity = SeloMeshIdentity<
    SoftwareKeyPair,
    VerifiedKelDirectory,
    StaticDelegationSource,
    RefusingAuthority,
>;

type BootstrapVerdict = Result<BridgeIdentity, SeloIdentityError>;

fn bootstrap_with(
    wire_limits: MeshWireLimits,
) -> Result<BootstrapVerdict, Box<dyn std::error::Error>> {
    let host_key = host_keypair()?;
    let trusted = BTreeSet::from([bootstrap_infra_node_aid(&host_key)?]);
    Ok(SeloMeshIdentity::bootstrap_infra(
        host_key,
        VerifiedKelDirectory::new(
            Verifier::new(VerificationPolicy::standard()),
            trusted.clone(),
            VerificationEpoch(1),
            AuthorityTime(10),
        ),
        StaticDelegationSource::empty(),
        RefusingAuthority,
        SeloMeshConfig {
            deployment: Box::<str>::from("selo-bridge")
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
            wire_limits,
        },
        &trusted,
    ))
}

#[test]
fn infra_identifier_round_trips_through_the_mesh_node() -> TestOutcome {
    let infra = InfraNodeAid::parse(NON_TRANSFERABLE_BASIC)?;
    let node = infra_mesh_node(&infra)?;
    assert_eq!(node.to_qb64(), NON_TRANSFERABLE_BASIC);
    assert_eq!(infra_node_aid(&node)?, infra);
    Ok(())
}

#[test]
fn device_identifier_round_trips_through_the_mesh_node() -> TestOutcome {
    let device = DeviceNodeAid::parse(SELF_ADDRESSING)?;
    let node = device_mesh_node(&device)?;
    assert_eq!(node.to_qb64(), SELF_ADDRESSING);
    assert_eq!(device_node_aid(&node)?, device);
    Ok(())
}

#[test]
fn transferable_mesh_node_is_not_an_infra_identifier() -> TestOutcome {
    for transferable in [SELF_ADDRESSING, TRANSFERABLE_BASIC] {
        let node: NodeAid = transferable.parse()?;
        let role_failure = match infra_node_aid(&node) {
            Err(MeshAidError::Role { source }) => source,
            other => return Err(format!("expected a role failure, got {other:?}").into()),
        };
        let expected = if transferable == TRANSFERABLE_BASIC {
            RoleIdentifierError::TransferableInfraPrefix
        } else {
            RoleIdentifierError::Malformed
        };
        assert_eq!(role_failure, expected);
    }
    Ok(())
}

#[test]
fn principal_role_follows_the_identifier_derivation() -> TestOutcome {
    let infra: PrincipalAid = NON_TRANSFERABLE_BASIC.parse()?;
    assert_eq!(
        principal_role(&infra)?,
        PrincipalRole::Infra(InfraNodeAid::parse(NON_TRANSFERABLE_BASIC)?)
    );
    for transferable in [SELF_ADDRESSING, TRANSFERABLE_BASIC] {
        let principal: PrincipalAid = transferable.parse()?;
        assert_eq!(
            principal_role(&principal)?,
            PrincipalRole::Controller(ControllerAid::parse(transferable)?)
        );
        assert_eq!(
            controller_mesh_principal(&ControllerAid::parse(transferable)?)?,
            principal
        );
    }
    Ok(())
}

#[test]
fn wire_limits_up_to_the_high_assurance_profile_are_accepted() -> TestOutcome {
    assert_eq!(
        bootstrap_with(HIGH_ASSURANCE_MESH_WIRE_LIMITS)??.wire_limits(),
        HIGH_ASSURANCE_MESH_WIRE_LIMITS
    );
    assert_eq!(
        bootstrap_with(DEFAULT_MESH_WIRE_LIMITS)??.wire_limits(),
        DEFAULT_MESH_WIRE_LIMITS
    );
    Ok(())
}

#[test]
fn wire_limits_above_the_high_assurance_profile_are_refused() -> TestOutcome {
    let proof_over = MeshWireLimits {
        proof_bytes: NonZeroUsize::new(131_073).ok_or("proof bytes")?,
        ..HIGH_ASSURANCE_MESH_WIRE_LIMITS
    };
    let input_over = MeshWireLimits {
        input_bytes: NonZeroUsize::new(524_289).ok_or("input bytes")?,
        ..HIGH_ASSURANCE_MESH_WIRE_LIMITS
    };
    let proof_under = MeshWireLimits {
        proof_bytes: NonZeroUsize::new(511).ok_or("proof bytes")?,
        ..HIGH_ASSURANCE_MESH_WIRE_LIMITS
    };
    for refused in [proof_over, input_over, proof_under] {
        assert!(matches!(
            bootstrap_with(refused)?,
            Err(SeloIdentityError::SizeLimit)
        ));
    }
    let proof_floor = MeshWireLimits {
        proof_bytes: NonZeroUsize::new(512).ok_or("proof bytes")?,
        ..HIGH_ASSURANCE_MESH_WIRE_LIMITS
    };
    assert_eq!(bootstrap_with(proof_floor)??.wire_limits(), proof_floor);
    Ok(())
}
