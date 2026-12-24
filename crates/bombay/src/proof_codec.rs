//! Field-by-field binary codecs of the proof envelope and the bounded reader they share.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use bombay::ports::identity::{
    ActorHost, ActorName, AdvertisedProtocol, AdvertisementEndpoint, AdvertisementLimits,
    AdvertisementRoute, AdvertisementRouteInput, AdvertisementVersion, AdvertisementWithdrawal,
    AuthorityTime, CallerSession, DeploymentId, DiscoveryEpoch, ForwardingHop, ForwardingLimits,
    ForwardingProvenance, ForwardingRefusal, ForwardingSupport, GrantId, GrantParent,
    NodeAdvertisement, NodeAdvertisementInput, NodeAid, Operation, OperationName,
    OperationPermission, PrincipalAid, ProofPurpose, ProtocolName, RequestBinding, RequestScope,
    RuntimeSessionId, ScopedActorId, TenantId, TopicContract, TopicName, TopicPublicationBinding,
    TopicPublisherId,
};
use cesr::core::indexer::IndexerBuilder;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::SignatureCode;
use cesr::core::primitives::Siger;

use crate::identity_error::SeloIdentityError;
use crate::proof_wire::{
    EPOCH_FENCED, EPOCH_VOLATILE, FWD_DISABLED, FWD_ENABLED, GrantView, MAX_ADV_ENDPOINTS,
    MAX_ADV_PROTOCOLS, MAX_DELEGATION_DEPTH, MAX_ENDPOINT_STR_BYTES, MAX_IDENTITY_STR_BYTES,
    MAX_SCOPES_PER_GRANT, MAX_SIGNATURE_QB64_BYTES, OPT_NONE, OPT_SOME, PARENT_DELEGATED,
    PARENT_ROOT, PERM_ADMINISTER, PERM_PUBLISH, PERM_SEND, PERM_STOP, PERM_SUBSCRIBE,
    PURPOSE_ADVERTISEMENT_WITHDRAWAL, PURPOSE_DENIAL, PURPOSE_FORWARD, PURPOSE_NODE_ADVERTISEMENT,
    PURPOSE_REPLY, PURPOSE_REQUEST, PURPOSE_TOPIC_PUBLICATION, ProofEnvelopeBody, ProofSignature,
    ROUTE_DIRECT, ROUTE_REDIRECT, SIG_INDEXED, SIG_UNINDEXED, SignedDelegationGrant,
    TOPIC_EPHEMERAL, TOPIC_REPLAYABLE_HISTORY,
};

pub(crate) const fn purpose_tag(purpose: ProofPurpose) -> u8 {
    match purpose {
        ProofPurpose::Request => PURPOSE_REQUEST,
        ProofPurpose::Forward => PURPOSE_FORWARD,
        ProofPurpose::Reply => PURPOSE_REPLY,
        ProofPurpose::Denial => PURPOSE_DENIAL,
        ProofPurpose::NodeAdvertisement => PURPOSE_NODE_ADVERTISEMENT,
        ProofPurpose::AdvertisementWithdrawal => PURPOSE_ADVERTISEMENT_WITHDRAWAL,
        ProofPurpose::TopicPublication => PURPOSE_TOPIC_PUBLICATION,
    }
}

pub(crate) const fn permission_tag(permission: OperationPermission) -> u8 {
    match permission {
        OperationPermission::Send => PERM_SEND,
        OperationPermission::Stop => PERM_STOP,
        OperationPermission::Administer => PERM_ADMINISTER,
        OperationPermission::Publish => PERM_PUBLISH,
        OperationPermission::Subscribe => PERM_SUBSCRIBE,
    }
}

pub(crate) fn decode_permission(tag: u8) -> Result<OperationPermission, SeloIdentityError> {
    match tag {
        PERM_SEND => Ok(OperationPermission::Send),
        PERM_STOP => Ok(OperationPermission::Stop),
        PERM_ADMINISTER => Ok(OperationPermission::Administer),
        PERM_PUBLISH => Ok(OperationPermission::Publish),
        PERM_SUBSCRIBE => Ok(OperationPermission::Subscribe),
        _ => Err(wire_err("unknown OperationPermission tag")),
    }
}

pub(crate) fn encode_body(
    out: &mut Vec<u8>,
    body: &ProofEnvelopeBody,
) -> Result<(), SeloIdentityError> {
    out.push(purpose_tag(body.purpose()));
    match body {
        ProofEnvelopeBody::Request {
            binding,
            delegation,
        } => {
            encode_request_binding(out, binding)?;
            if delegation.len() > MAX_DELEGATION_DEPTH {
                return Err(SeloIdentityError::SizeLimit);
            }
            write_u32(out, delegation.len())?;
            for grant in delegation {
                encode_signed_grant(out, grant)?;
            }
        }
        ProofEnvelopeBody::Forward(binding) => {
            let Some(provenance) = &binding.forwarding else {
                return Err(SeloIdentityError::InvalidForwardingProvenance {
                    refusal: ForwardingRefusal::Empty,
                });
            };
            provenance
                .validate_for_request(binding, ForwardingLimits::two_hop())
                .map_err(|refusal| SeloIdentityError::InvalidForwardingProvenance { refusal })?;
            encode_request_binding(out, binding)?;
        }
        ProofEnvelopeBody::Reply(binding) | ProofEnvelopeBody::Denial(binding) => {
            encode_request_binding(out, binding)?;
        }
        ProofEnvelopeBody::NodeAdvertisement(advertisement) => {
            encode_advertisement(out, advertisement)?;
        }
        ProofEnvelopeBody::AdvertisementWithdrawal(withdrawal) => {
            encode_withdrawal(out, withdrawal)?;
        }
        ProofEnvelopeBody::TopicPublication(binding) => {
            encode_topic_binding(out, binding)?;
        }
    }
    Ok(())
}

pub(crate) fn decode_body(
    reader: &mut WireReader<'_>,
) -> Result<ProofEnvelopeBody, SeloIdentityError> {
    let tag = reader.read_u8()?;
    match tag {
        PURPOSE_REQUEST => {
            let binding = decode_request_binding(reader)?;
            let count = reader.read_bounded_count(MAX_DELEGATION_DEPTH)?;
            let mut delegation = Vec::with_capacity(count);
            for _ in 0..count {
                delegation.push(decode_signed_grant(reader)?);
            }
            Ok(ProofEnvelopeBody::Request {
                binding,
                delegation,
            })
        }
        PURPOSE_FORWARD => {
            let binding = decode_request_binding(reader)?;
            let Some(provenance) = &binding.forwarding else {
                return Err(SeloIdentityError::InvalidForwardingProvenance {
                    refusal: ForwardingRefusal::Empty,
                });
            };
            provenance
                .validate_for_request(&binding, ForwardingLimits::two_hop())
                .map_err(|refusal| SeloIdentityError::InvalidForwardingProvenance { refusal })?;
            Ok(ProofEnvelopeBody::Forward(binding))
        }
        PURPOSE_REPLY => Ok(ProofEnvelopeBody::Reply(decode_request_binding(reader)?)),
        PURPOSE_DENIAL => Ok(ProofEnvelopeBody::Denial(decode_request_binding(reader)?)),
        PURPOSE_NODE_ADVERTISEMENT => Ok(ProofEnvelopeBody::NodeAdvertisement(
            decode_advertisement(reader)?,
        )),
        PURPOSE_ADVERTISEMENT_WITHDRAWAL => Ok(ProofEnvelopeBody::AdvertisementWithdrawal(
            decode_withdrawal(reader)?,
        )),
        PURPOSE_TOPIC_PUBLICATION => Ok(ProofEnvelopeBody::TopicPublication(decode_topic_binding(
            reader,
        )?)),
        _ => Err(wire_err("unknown ProofPurpose tag")),
    }
}

pub(crate) fn encode_request_binding(
    out: &mut Vec<u8>,
    binding: &RequestBinding,
) -> Result<(), SeloIdentityError> {
    write_len_str(
        out,
        &binding.caller.principal.to_qb64(),
        MAX_IDENTITY_STR_BYTES,
    )?;
    write_len_str(out, binding.caller.runtime.as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, binding.deployment.as_str(), MAX_IDENTITY_STR_BYTES)?;
    encode_scope(out, &binding.scope)?;
    write_len_str(out, &binding.target.node.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, binding.target.runtime.as_str(), MAX_IDENTITY_STR_BYTES)?;
    out.extend_from_slice(&binding.target.generation.to_be_bytes());
    out.extend_from_slice(&binding.sequence.to_be_bytes());
    write_len_str(out, &binding.grant_issuer.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    out.extend_from_slice(&binding.authority_revision.to_be_bytes());
    encode_forwarding(out, binding.forwarding.as_ref())
}

pub(crate) fn decode_request_binding(
    reader: &mut WireReader<'_>,
) -> Result<RequestBinding, SeloIdentityError> {
    let caller_principal = read_principal_aid(reader)?;
    let caller_runtime = read_name::<RuntimeSessionId>(reader)?;
    let deployment = read_name::<DeploymentId>(reader)?;
    let scope = decode_scope(reader)?;
    let target_node = read_node_aid(reader)?;
    let target_runtime = read_name::<RuntimeSessionId>(reader)?;
    let target_generation = reader.read_u64()?;
    let sequence = reader.read_u64()?;
    let grant_issuer = read_principal_aid(reader)?;
    let authority_revision = reader.read_u64()?;
    let forwarding = decode_forwarding(reader)?;
    let binding = RequestBinding {
        caller: CallerSession {
            principal: caller_principal,
            runtime: caller_runtime,
        },
        deployment,
        scope,
        target: ActorHost {
            node: target_node,
            runtime: target_runtime,
            generation: target_generation,
        },
        sequence,
        grant_issuer,
        authority_revision,
        forwarding,
    };
    if let Some(provenance) = &binding.forwarding {
        provenance
            .validate_for_request(&binding, ForwardingLimits::two_hop())
            .map_err(|refusal| SeloIdentityError::InvalidForwardingProvenance { refusal })?;
    }
    Ok(binding)
}

pub(crate) fn encode_scope(
    out: &mut Vec<u8>,
    scope: &RequestScope,
) -> Result<(), SeloIdentityError> {
    write_len_str(out, scope.tenant.as_str(), MAX_IDENTITY_STR_BYTES)?;
    encode_scoped_actor(out, &scope.actor)?;
    write_len_str(out, scope.protocol.as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, scope.operation.name.as_str(), MAX_IDENTITY_STR_BYTES)?;
    out.push(permission_tag(scope.operation.permission));
    Ok(())
}

pub(crate) fn decode_scope(reader: &mut WireReader<'_>) -> Result<RequestScope, SeloIdentityError> {
    let tenant = read_name::<TenantId>(reader)?;
    let actor = decode_scoped_actor(reader)?;
    let protocol = read_name::<ProtocolName>(reader)?;
    let name = read_name::<OperationName>(reader)?;
    let permission = decode_permission(reader.read_u8()?)?;
    Ok(RequestScope {
        tenant,
        actor,
        protocol,
        operation: Operation { name, permission },
    })
}

pub(crate) fn encode_scoped_actor(
    out: &mut Vec<u8>,
    actor: &ScopedActorId,
) -> Result<(), SeloIdentityError> {
    write_len_str(out, &actor.controller.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, actor.name.as_str(), MAX_IDENTITY_STR_BYTES)
}

pub(crate) fn decode_scoped_actor(
    reader: &mut WireReader<'_>,
) -> Result<ScopedActorId, SeloIdentityError> {
    Ok(ScopedActorId {
        controller: read_principal_aid(reader)?,
        name: read_name::<ActorName>(reader)?,
    })
}

pub(crate) fn encode_forwarding(
    out: &mut Vec<u8>,
    forwarding: Option<&ForwardingProvenance>,
) -> Result<(), SeloIdentityError> {
    match forwarding {
        None => out.push(OPT_NONE),
        Some(provenance) => {
            out.push(OPT_SOME);
            let hops = provenance.hops();
            write_u32(out, hops.len())?;
            for hop in hops {
                write_len_str(out, &hop.gateway.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
                write_len_str(out, hop.runtime.as_str(), MAX_IDENTITY_STR_BYTES)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn decode_forwarding(
    reader: &mut WireReader<'_>,
) -> Result<Option<ForwardingProvenance>, SeloIdentityError> {
    match reader.read_u8()? {
        OPT_NONE => Ok(None),
        OPT_SOME => {
            let limits = ForwardingLimits::two_hop();
            let count = reader.read_bounded_count(limits.max_hops.get())?;
            let mut hops = Vec::with_capacity(count);
            for _ in 0..count {
                hops.push(ForwardingHop {
                    gateway: read_node_aid(reader)?,
                    runtime: read_name::<RuntimeSessionId>(reader)?,
                });
            }
            ForwardingProvenance::new(hops, limits)
                .map(Some)
                .map_err(|refusal| SeloIdentityError::InvalidForwardingProvenance { refusal })
        }
        _ => Err(wire_err("unknown Option<ForwardingProvenance> tag")),
    }
}

pub(crate) fn encode_grant_fields(
    out: &mut Vec<u8>,
    grant: &GrantView<'_>,
) -> Result<(), SeloIdentityError> {
    write_len_str(out, &grant.id.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, grant.deployment.as_str(), MAX_IDENTITY_STR_BYTES)?;
    match grant.parent {
        GrantParent::Root => out.push(PARENT_ROOT),
        GrantParent::Delegated(parent_id) => {
            out.push(PARENT_DELEGATED);
            write_len_str(out, &parent_id.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
        }
    }
    write_len_str(out, &grant.issuer.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, &grant.subject.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    out.extend_from_slice(&grant.issuer_revision.to_be_bytes());
    out.extend_from_slice(&grant.expires_at.0.to_be_bytes());
    if grant.scopes.is_empty() {
        return Err(wire_err("delegation grant scopes must be non-empty"));
    }
    if grant.scopes.len() > MAX_SCOPES_PER_GRANT {
        return Err(SeloIdentityError::SizeLimit);
    }
    write_u32(out, grant.scopes.len())?;
    for scope in grant.scopes {
        encode_scope(out, scope)?;
    }
    Ok(())
}

pub(crate) fn encode_signed_grant(
    out: &mut Vec<u8>,
    grant: &SignedDelegationGrant,
) -> Result<(), SeloIdentityError> {
    grant.signature.validate_for_aid(&grant.issuer)?;
    encode_grant_fields(out, &grant.as_unsigned_parts())?;
    encode_signature(out, &grant.signature)
}

pub(crate) fn decode_signed_grant(
    reader: &mut WireReader<'_>,
) -> Result<SignedDelegationGrant, SeloIdentityError> {
    let id = read_grant_id(reader)?;
    let deployment = read_name::<DeploymentId>(reader)?;
    let parent = match reader.read_u8()? {
        PARENT_ROOT => GrantParent::Root,
        PARENT_DELEGATED => GrantParent::Delegated(read_grant_id(reader)?),
        _ => return Err(wire_err("unknown GrantParent tag")),
    };
    let issuer = read_principal_aid(reader)?;
    let subject = read_principal_aid(reader)?;
    let issuer_revision = reader.read_u64()?;
    let expires_at = AuthorityTime(reader.read_u64()?);
    let scope_count = reader.read_bounded_count(MAX_SCOPES_PER_GRANT)?;
    if scope_count == 0 {
        return Err(wire_err("delegation grant scopes must be non-empty"));
    }
    let mut scopes = BTreeSet::new();
    let mut previous: Option<RequestScope> = None;
    for _ in 0..scope_count {
        let scope = decode_scope(reader)?;
        if previous.as_ref().is_some_and(|prev| prev >= &scope) {
            return Err(wire_err("delegation scopes must be strictly ascending"));
        }
        previous = Some(scope.clone());
        scopes.insert(scope);
    }
    let signature = decode_signature(reader)?;
    signature.validate_for_aid(&issuer)?;
    Ok(SignedDelegationGrant {
        id,
        deployment,
        parent,
        issuer,
        subject,
        issuer_revision,
        expires_at,
        scopes,
        signature,
    })
}

pub(crate) fn encode_epoch(out: &mut Vec<u8>, epoch: DiscoveryEpoch) {
    match epoch {
        DiscoveryEpoch::Volatile => out.push(EPOCH_VOLATILE),
        DiscoveryEpoch::Fenced(value) => {
            out.push(EPOCH_FENCED);
            out.extend_from_slice(&value.get().to_be_bytes());
        }
    }
}

pub(crate) fn decode_epoch(
    reader: &mut WireReader<'_>,
) -> Result<DiscoveryEpoch, SeloIdentityError> {
    match reader.read_u8()? {
        EPOCH_VOLATILE => Ok(DiscoveryEpoch::Volatile),
        EPOCH_FENCED => {
            let value = NonZeroU64::new(reader.read_u64()?)
                .ok_or_else(|| wire_err("fenced DiscoveryEpoch must be nonzero"))?;
            Ok(DiscoveryEpoch::Fenced(value))
        }
        _ => Err(wire_err("unknown DiscoveryEpoch tag")),
    }
}

pub(crate) fn encode_advertisement(
    out: &mut Vec<u8>,
    advertisement: &NodeAdvertisement,
) -> Result<(), SeloIdentityError> {
    write_len_str(
        out,
        advertisement.deployment().as_str(),
        MAX_IDENTITY_STR_BYTES,
    )?;
    write_len_str(out, advertisement.tenant().as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, &advertisement.node().to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(
        out,
        advertisement.runtime().as_str(),
        MAX_IDENTITY_STR_BYTES,
    )?;
    encode_epoch(out, advertisement.version().epoch);
    out.extend_from_slice(&advertisement.version().sequence.to_be_bytes());
    out.extend_from_slice(&advertisement.wire_version().get().to_be_bytes());
    match advertisement.route() {
        AdvertisementRoute::Direct(direct) => {
            out.push(ROUTE_DIRECT);
            write_u32(out, direct.endpoints().len())?;
            for endpoint in direct.endpoints() {
                write_len_str(out, endpoint.as_str(), MAX_ENDPOINT_STR_BYTES)?;
            }
            write_u32(out, direct.protocols().len())?;
            for proto in direct.protocols() {
                write_len_str(out, proto.protocol.as_str(), MAX_IDENTITY_STR_BYTES)?;
                out.extend_from_slice(&proto.schema_version.get().to_be_bytes());
            }
            out.push(match direct.forwarding() {
                ForwardingSupport::Disabled => FWD_DISABLED,
                ForwardingSupport::Enabled => FWD_ENABLED,
            });
        }
        AdvertisementRoute::Redirect { target } => {
            out.push(ROUTE_REDIRECT);
            write_len_str(out, &target.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
        }
    }
    out.extend_from_slice(&advertisement.ttl_millis().get().to_be_bytes());
    out.extend_from_slice(&advertisement.expires_at().0.to_be_bytes());
    Ok(())
}

pub(crate) fn decode_advertisement(
    reader: &mut WireReader<'_>,
) -> Result<NodeAdvertisement, SeloIdentityError> {
    let deployment = read_name::<DeploymentId>(reader)?;
    let tenant = read_name::<TenantId>(reader)?;
    let node = read_node_aid(reader)?;
    let runtime = read_name::<RuntimeSessionId>(reader)?;
    let epoch = decode_epoch(reader)?;
    let sequence = reader.read_u64()?;
    let wire_version = NonZeroU64::new(reader.read_u64()?)
        .ok_or_else(|| wire_err("wire_version must be nonzero"))?;
    let route = decode_route(reader)?;
    let ttl_millis = NonZeroU64::new(reader.read_u64()?)
        .ok_or_else(|| wire_err("ttl_millis must be nonzero"))?;
    let expires_at = AuthorityTime(reader.read_u64()?);
    NodeAdvertisement::new(
        NodeAdvertisementInput {
            deployment,
            tenant,
            node,
            runtime,
            version: AdvertisementVersion { epoch, sequence },
            wire_version,
            route,
            ttl_millis,
            expires_at,
        },
        AdvertisementLimits::standard(),
    )
    .map_err(|err| wire_err(&format!("invalid NodeAdvertisement: {err:?}")))
}

pub(crate) fn decode_route(
    reader: &mut WireReader<'_>,
) -> Result<AdvertisementRouteInput, SeloIdentityError> {
    match reader.read_u8()? {
        ROUTE_DIRECT => {
            let endpoint_count = reader.read_bounded_count(MAX_ADV_ENDPOINTS)?;
            let endpoints = decode_sorted_endpoints(reader, endpoint_count)?;
            let proto_count = reader.read_bounded_count(MAX_ADV_PROTOCOLS)?;
            let protocols = decode_sorted_protocols(reader, proto_count)?;
            let forwarding = match reader.read_u8()? {
                FWD_DISABLED => ForwardingSupport::Disabled,
                FWD_ENABLED => ForwardingSupport::Enabled,
                _ => return Err(wire_err("unknown ForwardingSupport tag")),
            };
            Ok(AdvertisementRouteInput::Direct {
                endpoints,
                protocols,
                forwarding,
            })
        }
        ROUTE_REDIRECT => Ok(AdvertisementRouteInput::Redirect {
            target: read_node_aid(reader)?,
        }),
        _ => Err(wire_err("unknown AdvertisementRoute tag")),
    }
}

pub(crate) fn decode_sorted_endpoints(
    reader: &mut WireReader<'_>,
    count: usize,
) -> Result<Vec<AdvertisementEndpoint>, SeloIdentityError> {
    let mut endpoints = Vec::with_capacity(count);
    let mut previous: Option<AdvertisementEndpoint> = None;
    for _ in 0..count {
        let raw = reader.read_str(MAX_ENDPOINT_STR_BYTES)?;
        let endpoint = AdvertisementEndpoint::try_from(raw)
            .map_err(|err| wire_err(&format!("invalid AdvertisementEndpoint: {err:?}")))?;
        if previous.as_ref().is_some_and(|prev| prev >= &endpoint) {
            return Err(wire_err(
                "advertisement endpoints must be strictly ascending",
            ));
        }
        previous = Some(endpoint.clone());
        endpoints.push(endpoint);
    }
    Ok(endpoints)
}

pub(crate) fn decode_sorted_protocols(
    reader: &mut WireReader<'_>,
    count: usize,
) -> Result<Vec<AdvertisedProtocol>, SeloIdentityError> {
    let mut protocols = Vec::with_capacity(count);
    let mut previous: Option<AdvertisedProtocol> = None;
    for _ in 0..count {
        let protocol = read_name::<ProtocolName>(reader)?;
        let schema_version = NonZeroU64::new(reader.read_u64()?)
            .ok_or_else(|| wire_err("schema_version must be nonzero"))?;
        let entry = AdvertisedProtocol {
            protocol,
            schema_version,
        };
        if previous.as_ref().is_some_and(|prev| prev >= &entry) {
            return Err(wire_err(
                "advertisement protocols must be strictly ascending",
            ));
        }
        previous = Some(entry.clone());
        protocols.push(entry);
    }
    Ok(protocols)
}

pub(crate) fn encode_withdrawal(
    out: &mut Vec<u8>,
    withdrawal: &AdvertisementWithdrawal,
) -> Result<(), SeloIdentityError> {
    write_len_str(out, withdrawal.deployment.as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, withdrawal.tenant.as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, &withdrawal.node.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, withdrawal.runtime.as_str(), MAX_IDENTITY_STR_BYTES)?;
    encode_epoch(out, withdrawal.version.epoch);
    out.extend_from_slice(&withdrawal.version.sequence.to_be_bytes());
    out.extend_from_slice(&withdrawal.expires_at.0.to_be_bytes());
    Ok(())
}

pub(crate) fn decode_withdrawal(
    reader: &mut WireReader<'_>,
) -> Result<AdvertisementWithdrawal, SeloIdentityError> {
    Ok(AdvertisementWithdrawal {
        deployment: read_name::<DeploymentId>(reader)?,
        tenant: read_name::<TenantId>(reader)?,
        node: read_node_aid(reader)?,
        runtime: read_name::<RuntimeSessionId>(reader)?,
        version: AdvertisementVersion {
            epoch: decode_epoch(reader)?,
            sequence: reader.read_u64()?,
        },
        expires_at: AuthorityTime(reader.read_u64()?),
    })
}

pub(crate) fn encode_topic_binding(
    out: &mut Vec<u8>,
    binding: &TopicPublicationBinding,
) -> Result<(), SeloIdentityError> {
    if binding.sequence == u64::MAX {
        return Err(SeloIdentityError::InvalidTopicSequence);
    }
    write_len_str(out, binding.deployment.as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, binding.tenant.as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, binding.topic.as_str(), MAX_IDENTITY_STR_BYTES)?;
    out.push(match binding.contract {
        TopicContract::Ephemeral => TOPIC_EPHEMERAL,
        TopicContract::ReplayableHistory => TOPIC_REPLAYABLE_HISTORY,
    });
    out.extend_from_slice(&binding.schema_version.get().to_be_bytes());
    write_len_str(
        out,
        &binding.publisher.node.to_qb64(),
        MAX_IDENTITY_STR_BYTES,
    )?;
    write_len_str(
        out,
        &binding.publisher.principal.to_qb64(),
        MAX_IDENTITY_STR_BYTES,
    )?;
    write_len_str(
        out,
        binding.publisher.runtime.as_str(),
        MAX_IDENTITY_STR_BYTES,
    )?;
    encode_scoped_actor(out, &binding.publisher.actor)?;
    encode_epoch(out, binding.epoch);
    out.extend_from_slice(&binding.sequence.to_be_bytes());
    write_len_str(out, &binding.grant_issuer.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    out.extend_from_slice(&binding.authority_revision.to_be_bytes());
    out.extend_from_slice(&binding.expires_at.0.to_be_bytes());
    Ok(())
}

pub(crate) fn decode_topic_binding(
    reader: &mut WireReader<'_>,
) -> Result<TopicPublicationBinding, SeloIdentityError> {
    let deployment = read_name::<DeploymentId>(reader)?;
    let tenant = read_name::<TenantId>(reader)?;
    let raw_topic = reader.read_str(MAX_IDENTITY_STR_BYTES)?;
    let topic = TopicName::try_from(raw_topic)
        .map_err(|err| wire_err(&format!("invalid TopicName: {err:?}")))?;
    let contract = match reader.read_u8()? {
        TOPIC_EPHEMERAL => TopicContract::Ephemeral,
        TOPIC_REPLAYABLE_HISTORY => TopicContract::ReplayableHistory,
        _ => return Err(wire_err("unknown TopicContract tag")),
    };
    let schema_version = NonZeroU64::new(reader.read_u64()?)
        .ok_or_else(|| wire_err("topic schema_version must be nonzero"))?;
    let publisher = TopicPublisherId {
        node: read_node_aid(reader)?,
        principal: read_principal_aid(reader)?,
        runtime: read_name::<RuntimeSessionId>(reader)?,
        actor: decode_scoped_actor(reader)?,
    };
    let epoch = decode_epoch(reader)?;
    let sequence = reader.read_u64()?;
    if sequence == u64::MAX {
        return Err(SeloIdentityError::InvalidTopicSequence);
    }
    let grant_issuer = read_principal_aid(reader)?;
    let authority_revision = reader.read_u64()?;
    let expires_at = AuthorityTime(reader.read_u64()?);
    Ok(TopicPublicationBinding {
        deployment,
        tenant,
        topic,
        contract,
        schema_version,
        publisher,
        epoch,
        sequence,
        grant_issuer,
        authority_revision,
        expires_at,
    })
}

pub(crate) fn encode_signature(
    out: &mut Vec<u8>,
    signature: &ProofSignature,
) -> Result<(), SeloIdentityError> {
    match signature {
        ProofSignature::Unindexed(cigar) => {
            out.push(SIG_UNINDEXED);
            write_len_str(out, &cigar.to_qb64(), MAX_SIGNATURE_QB64_BYTES)
        }
        ProofSignature::Indexed(siger) => {
            out.push(SIG_INDEXED);
            write_len_str(out, &siger.to_qb64(), MAX_SIGNATURE_QB64_BYTES)
        }
    }
}

pub(crate) fn decode_signature(
    reader: &mut WireReader<'_>,
) -> Result<ProofSignature, SeloIdentityError> {
    match reader.read_u8()? {
        SIG_UNINDEXED => {
            let raw = reader.read_str(MAX_SIGNATURE_QB64_BYTES)?;
            if !is_cesr_qb64_ascii(raw.as_bytes()) {
                return Err(SeloIdentityError::NonCanonicalSignature);
            }
            let matter = MatterBuilder::new()
                .from_qualified_base64(raw.as_bytes())
                .map_err(|source| wire_err(&format!("invalid Cigar qb64: {source}")))?;
            let narrowed = matter
                .narrow::<SignatureCode>()
                .map_err(|source| wire_err(&format!("invalid Cigar code: {source}")))?;
            let cigar = narrowed.into_static();
            if cigar.to_qb64() != raw {
                return Err(SeloIdentityError::NonCanonicalSignature);
            }
            ProofSignature::from_cigar(cigar)
        }
        SIG_INDEXED => {
            let raw = reader.read_str(MAX_SIGNATURE_QB64_BYTES)?;
            if !is_cesr_qb64_ascii(raw.as_bytes()) {
                return Err(SeloIdentityError::NonCanonicalSignature);
            }
            let (indexer, consumed) = IndexerBuilder::new()
                .from_qb64(raw.as_bytes())
                .map_err(|source| wire_err(&format!("invalid Siger qb64: {source}")))?;
            if consumed != raw.len() {
                return Err(SeloIdentityError::NonCanonicalSignature);
            }
            let siger = Siger::new(indexer);
            if siger.to_qb64() != raw {
                return Err(SeloIdentityError::NonCanonicalSignature);
            }
            ProofSignature::from_siger(&siger)
        }
        _ => Err(wire_err("unknown ProofSignature tag")),
    }
}

pub(crate) fn is_cesr_qb64_ascii(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) fn write_u32(out: &mut Vec<u8>, value: usize) -> Result<(), SeloIdentityError> {
    let encoded = u32::try_from(value).map_err(|_overflow| SeloIdentityError::SizeLimit)?;
    out.extend_from_slice(&encoded.to_be_bytes());
    Ok(())
}

pub(crate) fn write_len_str(
    out: &mut Vec<u8>,
    value: &str,
    max_bytes: usize,
) -> Result<(), SeloIdentityError> {
    if value.len() > max_bytes {
        return Err(SeloIdentityError::SizeLimit);
    }
    write_u32(out, value.len())?;
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

pub(crate) fn read_name<Name>(reader: &mut WireReader<'_>) -> Result<Name, SeloIdentityError>
where
    Name: TryFrom<Box<str>, Error = bombay::ports::identity::IdentityNameError>,
{
    let raw = reader.read_str(MAX_IDENTITY_STR_BYTES)?;
    Name::try_from(Box::from(raw))
        .map_err(|err| wire_err(&format!("invalid identity name: {err:?}")))
}

pub(crate) fn read_principal_aid(
    reader: &mut WireReader<'_>,
) -> Result<PrincipalAid, SeloIdentityError> {
    let raw = reader.read_str(MAX_IDENTITY_STR_BYTES)?;
    let parsed: PrincipalAid = raw
        .parse()
        .map_err(|_err| SeloIdentityError::InvalidIdentifier)?;
    if parsed.to_qb64() != raw {
        return Err(SeloIdentityError::InvalidIdentifier);
    }
    Ok(parsed)
}

pub(crate) fn read_node_aid(reader: &mut WireReader<'_>) -> Result<NodeAid, SeloIdentityError> {
    let raw = reader.read_str(MAX_IDENTITY_STR_BYTES)?;
    let parsed: NodeAid = raw
        .parse()
        .map_err(|_err| SeloIdentityError::InvalidIdentifier)?;
    if parsed.to_qb64() != raw {
        return Err(SeloIdentityError::InvalidIdentifier);
    }
    Ok(parsed)
}

pub(crate) fn read_grant_id(reader: &mut WireReader<'_>) -> Result<GrantId, SeloIdentityError> {
    let raw = reader.read_str(MAX_IDENTITY_STR_BYTES)?;
    let parsed: GrantId = raw
        .parse()
        .map_err(|_err| SeloIdentityError::InvalidIdentifier)?;
    if parsed.to_qb64() != raw {
        return Err(SeloIdentityError::InvalidIdentifier);
    }
    Ok(parsed)
}

pub(crate) fn wire_err(reason: &str) -> SeloIdentityError {
    SeloIdentityError::WireDecode {
        reason: reason.to_owned(),
    }
}

pub(crate) struct WireReader<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> WireReader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }

    pub(crate) fn read_exact(&mut self, len: usize) -> Result<&'a [u8], SeloIdentityError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| wire_err("wire offset overflow"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| wire_err("unexpected end of proof wire bytes"))?;
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, SeloIdentityError> {
        Ok(self.read_exact(1)?[0])
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, SeloIdentityError> {
        let slice = self.read_exact(4)?;
        let mut buf = [0u8; 4];
        buf.copy_from_slice(slice);
        Ok(u32::from_be_bytes(buf))
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64, SeloIdentityError> {
        let slice = self.read_exact(8)?;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(slice);
        Ok(u64::from_be_bytes(buf))
    }

    pub(crate) fn read_bounded_count(&mut self, max: usize) -> Result<usize, SeloIdentityError> {
        let raw =
            usize::try_from(self.read_u32()?).map_err(|_overflow| SeloIdentityError::SizeLimit)?;
        if raw > max {
            return Err(SeloIdentityError::SizeLimit);
        }
        Ok(raw)
    }

    pub(crate) fn read_str(&mut self, max_bytes: usize) -> Result<&'a str, SeloIdentityError> {
        let len = self.read_bounded_count(max_bytes)?;
        let slice = self.read_exact(len)?;
        std::str::from_utf8(slice).map_err(|_err| wire_err("invalid UTF-8 in proof string"))
    }
}
