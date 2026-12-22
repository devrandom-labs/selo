//! Conversion between Selo's role-branded identifiers and Bombay's mesh identifiers.
//!
//! `bombay-rs 0.20.0` builds `NodeAid` / `PrincipalAid` on `keri-events 0.6`, so the two
//! sides meet only in canonical qualified Base64 text.

use std::collections::BTreeSet;
use std::num::{NonZeroU64, NonZeroUsize};

use bombay::ports::identity::{
    AuthorityTime, AuthorizationDenial, CallContext, CallerSession, DiscoveryEpoch, EvidenceClaims,
    NodeAid, OperationPermission, PrincipalAid, RequestBinding, RuntimeSessionId,
    VerificationEpoch,
};
use bombay::remote::{
    ConnectionEndpoints, CredentialSource, DEFAULT_MESH_WIRE_LIMITS, MeshIdentity, MeshWireLimits,
    Network, OwnedResponderAuthority,
};
use selo_bombay::{
    DelegationAuthority, HIGH_ASSURANCE_MESH_WIRE_LIMITS, MeshAidError, MeshAuthority,
    PrincipalRole, SeloIdentityError, SeloMeshConfig, SeloMeshIdentity, StaticDelegationSource,
    VerifiedKelDirectory, WireLimit, bootstrap_infra_node_aid, caller_device_node,
    controller_mesh_principal, device_mesh_node, device_node_aid, device_principal,
    infra_mesh_node, infra_node_aid, principal_device_node, principal_role,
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
fn principal_role_brands_only_what_the_identifier_text_establishes() -> TestOutcome {
    let infra: PrincipalAid = NON_TRANSFERABLE_BASIC.parse()?;
    assert_eq!(
        principal_role(&infra)?,
        PrincipalRole::Infra(InfraNodeAid::parse(NON_TRANSFERABLE_BASIC)?)
    );

    let controller: PrincipalAid = TRANSFERABLE_BASIC.parse()?;
    assert_eq!(
        principal_role(&controller)?,
        PrincipalRole::Controller(ControllerAid::parse(TRANSFERABLE_BASIC)?)
    );

    // A self-addressing identifier is a controller or a delegated device; its text does not
    // say which, so it is branded as neither.
    let self_addressing: PrincipalAid = SELF_ADDRESSING.parse()?;
    assert_eq!(
        principal_role(&self_addressing)?,
        PrincipalRole::SelfAddressing
    );
    Ok(())
}

#[test]
fn controller_identifier_round_trips_through_the_mesh_principal() -> TestOutcome {
    for transferable in [SELF_ADDRESSING, TRANSFERABLE_BASIC] {
        let principal = controller_mesh_principal(&ControllerAid::parse(transferable)?)?;
        assert_eq!(principal.to_qb64(), transferable);
    }
    Ok(())
}

#[test]
fn device_identifier_round_trips_through_the_mesh_principal() -> TestOutcome {
    let device = DeviceNodeAid::parse(SELF_ADDRESSING)?;
    let principal = device_principal(&device)?;
    assert_eq!(principal.to_qb64(), SELF_ADDRESSING);
    assert_eq!(principal_device_node(&principal)?, device);
    Ok(())
}

#[test]
fn a_basic_prefix_principal_designates_no_device() -> TestOutcome {
    for basic in [TRANSFERABLE_BASIC, NON_TRANSFERABLE_BASIC] {
        let principal: PrincipalAid = basic.parse()?;
        let role_failure = match principal_device_node(&principal) {
            Err(MeshAidError::Role { source }) => source,
            other => return Err(format!("expected a role failure, got {other:?}").into()),
        };
        assert_eq!(role_failure, RoleIdentifierError::DeviceNotSelfAddressing);
    }
    Ok(())
}

fn call_from(principal: &str) -> Result<CallContext, Box<dyn std::error::Error>> {
    Ok(CallContext::new(
        CallerSession {
            principal: principal.parse()?,
            runtime: RuntimeSessionId::try_from(Box::<str>::from("device-runtime"))
                .map_err(|err| format!("invalid runtime session id: {err:?}"))?,
        },
        None,
        OperationPermission::Send,
    ))
}

#[test]
fn the_calling_device_is_read_from_the_verified_caller() -> TestOutcome {
    assert_eq!(
        caller_device_node(&call_from(SELF_ADDRESSING)?)?,
        DeviceNodeAid::parse(SELF_ADDRESSING)?
    );
    for basic in [TRANSFERABLE_BASIC, NON_TRANSFERABLE_BASIC] {
        let role_failure = match caller_device_node(&call_from(basic)?) {
            Err(MeshAidError::Role { source }) => source,
            other => return Err(format!("expected a role failure, got {other:?}").into()),
        };
        assert_eq!(role_failure, RoleIdentifierError::DeviceNotSelfAddressing);
    }
    Ok(())
}

/// The limit a refused configuration names and the range it had to fall in.
#[derive(Debug, Eq, PartialEq)]
struct RefusedLimit {
    limit: WireLimit,
    configured: usize,
    floor: usize,
    ceiling: usize,
}

fn refused_limit(wire_limits: MeshWireLimits) -> Result<RefusedLimit, Box<dyn std::error::Error>> {
    match bootstrap_with(wire_limits)? {
        Err(SeloIdentityError::WireLimitOutOfRange {
            limit,
            configured,
            floor,
            ceiling,
        }) => Ok(RefusedLimit {
            limit,
            configured,
            floor,
            ceiling,
        }),
        Err(other) => Err(format!("expected a wire limit refusal, got {other:?}").into()),
        Ok(_accepted) => Err("wire limits were accepted".into()),
    }
}

fn limit(value: usize) -> Result<NonZeroUsize, Box<dyn std::error::Error>> {
    Ok(NonZeroUsize::new(value).ok_or("wire limit is zero")?)
}

/// The smallest limits a Selo node runs under: one full frame batch, the largest proof
/// envelope, a maximum-size push teaser as one JSON string, and Bombay's default nesting and
/// parser depth.
fn smallest_admissible_limits() -> Result<MeshWireLimits, Box<dyn std::error::Error>> {
    Ok(MeshWireLimits {
        input_bytes: limit(327_680)?,
        proof_bytes: limit(131_072)?,
        token_bytes: limit(2_731)?,
        nesting: limit(8)?,
        parser_states: limit(32)?,
    })
}

#[test]
fn wire_limits_from_selos_floor_to_the_high_assurance_profile_are_accepted() -> TestOutcome {
    assert_eq!(
        bootstrap_with(HIGH_ASSURANCE_MESH_WIRE_LIMITS)??.wire_limits(),
        HIGH_ASSURANCE_MESH_WIRE_LIMITS
    );
    let floor = smallest_admissible_limits()?;
    assert_eq!(bootstrap_with(floor)??.wire_limits(), floor);
    Ok(())
}

#[test]
fn bombays_default_wire_limits_cannot_carry_selo_messages() -> TestOutcome {
    assert_eq!(
        refused_limit(DEFAULT_MESH_WIRE_LIMITS)?,
        RefusedLimit {
            limit: WireLimit::InputBytes,
            configured: 8_192,
            floor: 327_680,
            ceiling: 524_288,
        }
    );
    Ok(())
}

#[test]
fn each_wire_limit_is_refused_one_below_its_floor() -> TestOutcome {
    let floor = smallest_admissible_limits()?;
    for (refused, expected) in [
        (
            MeshWireLimits {
                input_bytes: limit(327_679)?,
                ..floor
            },
            RefusedLimit {
                limit: WireLimit::InputBytes,
                configured: 327_679,
                floor: 327_680,
                ceiling: 524_288,
            },
        ),
        (
            MeshWireLimits {
                proof_bytes: limit(131_071)?,
                ..floor
            },
            RefusedLimit {
                limit: WireLimit::ProofBytes,
                configured: 131_071,
                floor: 131_072,
                ceiling: 131_072,
            },
        ),
        (
            MeshWireLimits {
                token_bytes: limit(2_730)?,
                ..floor
            },
            RefusedLimit {
                limit: WireLimit::TokenBytes,
                configured: 2_730,
                floor: 2_731,
                ceiling: 131_072,
            },
        ),
        (
            MeshWireLimits {
                nesting: limit(7)?,
                ..floor
            },
            RefusedLimit {
                limit: WireLimit::Nesting,
                configured: 7,
                floor: 8,
                ceiling: 16,
            },
        ),
        (
            MeshWireLimits {
                parser_states: limit(31)?,
                ..floor
            },
            RefusedLimit {
                limit: WireLimit::ParserStates,
                configured: 31,
                floor: 32,
                ceiling: 64,
            },
        ),
    ] {
        assert_eq!(refused_limit(refused)?, expected);
    }
    Ok(())
}

#[test]
fn each_wire_limit_is_refused_one_above_the_high_assurance_profile() -> TestOutcome {
    for (refused, expected) in [
        (
            MeshWireLimits {
                input_bytes: limit(524_289)?,
                ..HIGH_ASSURANCE_MESH_WIRE_LIMITS
            },
            RefusedLimit {
                limit: WireLimit::InputBytes,
                configured: 524_289,
                floor: 327_680,
                ceiling: 524_288,
            },
        ),
        (
            MeshWireLimits {
                proof_bytes: limit(131_073)?,
                ..HIGH_ASSURANCE_MESH_WIRE_LIMITS
            },
            RefusedLimit {
                limit: WireLimit::ProofBytes,
                configured: 131_073,
                floor: 131_072,
                ceiling: 131_072,
            },
        ),
        (
            MeshWireLimits {
                token_bytes: limit(131_073)?,
                ..HIGH_ASSURANCE_MESH_WIRE_LIMITS
            },
            RefusedLimit {
                limit: WireLimit::TokenBytes,
                configured: 131_073,
                floor: 2_731,
                ceiling: 131_072,
            },
        ),
        (
            MeshWireLimits {
                nesting: limit(17)?,
                ..HIGH_ASSURANCE_MESH_WIRE_LIMITS
            },
            RefusedLimit {
                limit: WireLimit::Nesting,
                configured: 17,
                floor: 8,
                ceiling: 16,
            },
        ),
        (
            MeshWireLimits {
                parser_states: limit(65)?,
                ..HIGH_ASSURANCE_MESH_WIRE_LIMITS
            },
            RefusedLimit {
                limit: WireLimit::ParserStates,
                configured: 65,
                floor: 32,
                ceiling: 64,
            },
        ),
        (
            MeshWireLimits {
                token_bytes: NonZeroUsize::MAX,
                ..HIGH_ASSURANCE_MESH_WIRE_LIMITS
            },
            RefusedLimit {
                limit: WireLimit::TokenBytes,
                configured: usize::MAX,
                floor: 2_731,
                ceiling: 131_072,
            },
        ),
    ] {
        assert_eq!(refused_limit(refused)?, expected);
    }
    Ok(())
}
