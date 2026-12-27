//! Production [`MeshAuthority`] for `selo-node` enforcing role-scoped protocols, strict
//! responder ownership (`actor.controller == target.node`), live terminal device revocation
//! checks, and Desktop Router tenant-scoped forwarding (`H5`, `Answer (ii)`, `HLD §2.5`).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::sync::Arc;

use bombay::ports::identity::{
    AuthorityTime, AuthorizationDenial, AuthorizationRefusal, CallerSession, DelegationDepth,
    DelegationRoot, DeploymentId, EvidenceClaims, ForwardingRefusal, HostedActor, HostingGrant,
    IdentityNameError, IssuerAuthority, Operation, OperationPermission, PrincipalAid,
    RequestBinding, RequestScope, TenantId, TopicAuthorityRequest, TopicName,
    TopicPublicationBinding,
};
use bombay::remote::OwnedResponderAuthority;
use selo_bombay::{
    DEVICE_MAILBOX_PROTOCOL, DelegationAuthority, MeshAuthority, OAUTH_GRANT_PROTOCOL,
    REGISTRAR_PROTOCOL, TEL_REGISTRY_PROTOCOL, WATCHER_PROTOCOL, WITNESS_PROTOCOL,
};
use tokio::sync::watch;

use crate::cli::NodeRoleProfile;

use super::MeshDirectorySnapshot;

const TOPIC_GATE_PREFIX: &str = "topic-sub-";
const TOPIC_GATE_OPERATIONS: &[&str] = &["subscribe"];
const HUB_MAILBOX_OPERATIONS: &[&str] =
    &["enqueue", "enqueue_external", "fetch_batch", "ack_up_to"];
const TEL_REGISTRY_OPERATIONS: &[&str] = &[
    "submit_tel_frame",
    "query_tel_status",
    "query_tel_cesr_range",
];
const OAUTH_GRANT_OPERATIONS: &[&str] = &[
    "stage_par",
    "consume_par",
    "issue_auth_code",
    "redeem_auth_code",
    "burn_challenge",
    "burn_dpop_jti",
    "stage_device_flow",
    "approve_device_flow",
    "deny_device_flow",
    "poll_device_flow",
    "put_vlei_presentation",
    "read_vlei_presentation",
    "list_active_vlei_presentations",
];
const MAX_DELEGATION_HOPS: NonZeroUsize = match NonZeroUsize::new(2) {
    Some(depth) => depth,
    None => unreachable!(),
};

/// Configuration constructing a role-scoped [`NodeMeshAuthority`].
#[derive(Clone, Debug)]
pub struct NodeAuthorityConfig {
    /// Deployment identifier.
    pub deployment: DeploymentId,
    /// Operational role profile of this node (controls which protocols are exposed).
    pub profile: NodeRoleProfile,
    /// This node's own infrastructure principal AID.
    pub self_principal: PrincipalAid,
    /// Pinned infrastructure principals authorized to sign or chain delegation grants
    /// (this node + trusted enrolment/deployment infrastructure roots).
    pub grant_issuers: BTreeSet<PrincipalAid>,
    /// Authority revision of active grant issuers.
    pub issuer_revision: u64,
    /// Exclusive expiry bound for responder/delegation root authority.
    pub authority_expires_at: AuthorityTime,
    /// Optional tenant restriction enforced on Desktop Router forwarding (`HLD §2.5`).
    pub tenant_scope: Option<TenantId>,
}

/// Role-scoped, live-revocation-aware [`MeshAuthority`] for a running `selo-node` daemon.
#[derive(Clone)]
pub struct NodeMeshAuthority {
    config: NodeAuthorityConfig,
    snapshot_rx: watch::Receiver<Arc<MeshDirectorySnapshot>>,
}

impl NodeMeshAuthority {
    /// Create a [`NodeMeshAuthority`] reading live revocations from `snapshot_rx`.
    #[must_use]
    pub const fn new(
        config: NodeAuthorityConfig,
        snapshot_rx: watch::Receiver<Arc<MeshDirectorySnapshot>>,
    ) -> Self {
        Self {
            config,
            snapshot_rx,
        }
    }

    fn current_snapshot(&self) -> Arc<MeshDirectorySnapshot> {
        Arc::clone(&self.snapshot_rx.borrow())
    }

    fn allowed_operations(&self, protocol: &str) -> Option<&'static [&'static str]> {
        if protocol.starts_with(TOPIC_GATE_PREFIX) {
            return Some(TOPIC_GATE_OPERATIONS);
        }
        match (self.config.profile, protocol) {
            (NodeRoleProfile::Witness { .. } | NodeRoleProfile::AllRoles, WITNESS_PROTOCOL) => {
                Some(&["submit", "query_kel_range", "query_receipt_range"])
            }
            (
                NodeRoleProfile::ServiceHub { .. } | NodeRoleProfile::AllRoles,
                REGISTRAR_PROTOCOL,
            ) => Some(&[
                "claim_handle",
                "publish_directory",
                "resolve_handle",
                "resolve_trusted_senders",
                "device_standing",
            ]),
            (
                NodeRoleProfile::ServiceHub { .. } | NodeRoleProfile::AllRoles,
                DEVICE_MAILBOX_PROTOCOL,
            ) => Some(HUB_MAILBOX_OPERATIONS),
            (
                NodeRoleProfile::ServiceHub { .. } | NodeRoleProfile::AllRoles,
                TEL_REGISTRY_PROTOCOL,
            ) => Some(TEL_REGISTRY_OPERATIONS),
            (
                NodeRoleProfile::ServiceHub { .. } | NodeRoleProfile::AllRoles,
                OAUTH_GRANT_PROTOCOL,
            ) => Some(OAUTH_GRANT_OPERATIONS),
            _ => None,
        }
    }

    /// Operations recognized on a trusted remote peer when this node forwards two-hop traffic.
    fn forwarding_operations(protocol: &str) -> Option<&'static [&'static str]> {
        if protocol.starts_with(TOPIC_GATE_PREFIX) {
            return Some(TOPIC_GATE_OPERATIONS);
        }
        match protocol {
            WITNESS_PROTOCOL => Some(&["submit", "query_kel_range", "query_receipt_range"]),
            REGISTRAR_PROTOCOL => Some(&[
                "claim_handle",
                "publish_directory",
                "resolve_handle",
                "resolve_trusted_senders",
                "device_standing",
            ]),
            DEVICE_MAILBOX_PROTOCOL => Some(&["enqueue", "fetch_batch", "ack_up_to"]),
            WATCHER_PROTOCOL => Some(&["query_standing"]),
            _ => None,
        }
    }

    fn scopes_for_operations(
        requested: &RequestScope,
        operations: &[&str],
    ) -> Option<BTreeSet<RequestScope>> {
        operations
            .iter()
            .map(|op| {
                parse_name(op).map(|name| RequestScope {
                    operation: Operation {
                        name,
                        permission: OperationPermission::Send,
                    },
                    ..requested.clone()
                })
            })
            .collect::<Result<BTreeSet<RequestScope>, IdentityNameError>>()
            .ok()
    }

    fn delegated_scopes(&self, requested: &RequestScope) -> Option<BTreeSet<RequestScope>> {
        let operations = self.allowed_operations(requested.protocol.as_str())?;
        Self::scopes_for_operations(requested, operations)
    }
}

impl MeshAuthority for NodeMeshAuthority {
    fn responder_authority(&self, request: &RequestBinding) -> Option<OwnedResponderAuthority> {
        // Answer (ii): Enforce actor.controller == target.node instead of echoing blindly.
        let target_principal = PrincipalAid::from(request.target.node.clone());
        if request.scope.actor.controller != target_principal {
            return None;
        }
        if request.deployment != self.config.deployment {
            return None;
        }
        Some(OwnedResponderAuthority {
            hosting: HostingGrant {
                deployment: self.config.deployment.clone(),
                target: HostedActor {
                    actor: request.scope.actor.clone(),
                    placement: request.target.clone(),
                },
                controller_revision: self.config.issuer_revision,
                expires_at: self.config.authority_expires_at,
            },
            controller: IssuerAuthority::Active {
                revision: self.config.issuer_revision,
            },
            authoritative_epoch: None,
        })
    }

    fn delegation_authority(&self, request: &RequestBinding) -> Option<DelegationAuthority> {
        if request.deployment != self.config.deployment {
            return None;
        }
        let target_principal = PrincipalAid::from(request.target.node.clone());
        if request.scope.actor.controller != target_principal {
            return None;
        }
        let (root_issuer, scopes) = if target_principal == self.config.self_principal {
            (
                self.config.self_principal.clone(),
                self.delegated_scopes(&request.scope)?,
            )
        } else if self.config.profile.forwarding_enabled()
            && self.config.grant_issuers.contains(&target_principal)
        {
            // Two-hop gateway forwarding (`C -> G -> T`): validate the caller's delegation chain
            // against the trusted target node's delegation root before forwarding.
            let ops = Self::forwarding_operations(request.scope.protocol.as_str())?;
            (
                target_principal,
                Self::scopes_for_operations(&request.scope, ops)?,
            )
        } else {
            return None;
        };
        let mut issuers = BTreeMap::new();
        for issuer in &self.config.grant_issuers {
            issuers.insert(
                issuer.clone(),
                IssuerAuthority::Active {
                    revision: self.config.issuer_revision,
                },
            );
        }
        issuers.insert(
            self.config.self_principal.clone(),
            IssuerAuthority::Active {
                revision: self.config.issuer_revision,
            },
        );
        Some(DelegationAuthority {
            root: DelegationRoot {
                deployment: self.config.deployment.clone(),
                issuer: root_issuer,
                expires_at: self.config.authority_expires_at,
                depth: DelegationDepth::UpTo(MAX_DELEGATION_HOPS),
                scopes,
            },
            issuers,
        })
    }

    fn authorize_inbound(
        &self,
        _claims: &EvidenceClaims,
        request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial> {
        if request.deployment != self.config.deployment {
            return Err(AuthorizationDenial::Forbidden);
        }
        let Some(allowed_ops) = self.allowed_operations(request.scope.protocol.as_str()) else {
            return Err(AuthorizationDenial::Forbidden);
        };
        if !allowed_ops.contains(&request.scope.operation.name.as_str()) {
            return Err(AuthorizationDenial::Forbidden);
        }
        // Clone Arc and drop watch borrow before inspecting snapshot (Low #2).
        let snapshot = self.current_snapshot();
        if snapshot.is_device_revoked(&request.caller.principal) {
            return Err(AuthorizationDenial::Forbidden);
        }
        Ok(())
    }

    fn authorize_inbound_publication(
        &self,
        _claims: &EvidenceClaims,
        binding: &TopicPublicationBinding,
    ) -> Result<(), AuthorizationDenial> {
        if binding.deployment != self.config.deployment {
            return Err(AuthorizationDenial::Forbidden);
        }
        Ok(())
    }

    fn authorize_forwarding(
        &self,
        _claims: &EvidenceClaims,
        request: &RequestBinding,
    ) -> Result<(), ForwardingRefusal> {
        if !self.config.profile.forwarding_enabled() {
            return Err(ForwardingRefusal::PolicyDenied);
        }
        // Forwarding requires an explicit tenant scope (fail-closed if omitted).
        let Some(required_tenant) = &self.config.tenant_scope else {
            return Err(ForwardingRefusal::PolicyDenied);
        };
        if &request.scope.tenant != required_tenant {
            return Err(ForwardingRefusal::PolicyDenied);
        }
        let Some(allowed_ops) = Self::forwarding_operations(request.scope.protocol.as_str()) else {
            return Err(ForwardingRefusal::PolicyDenied);
        };
        if !allowed_ops.contains(&request.scope.operation.name.as_str()) {
            return Err(ForwardingRefusal::PolicyDenied);
        }
        let snapshot = self.current_snapshot();
        if snapshot.is_device_revoked(&request.caller.principal) {
            return Err(ForwardingRefusal::PolicyDenied);
        }
        Ok(())
    }

    fn authorize_topic(&self, request: &TopicAuthorityRequest) -> Result<(), AuthorizationRefusal> {
        if request.deployment != self.config.deployment {
            return Err(AuthorizationRefusal::Binding);
        }
        Ok(())
    }

    fn authorize_topic_subscribe(
        &self,
        subscriber: &CallerSession,
        _topic: &TopicName,
    ) -> Result<(), AuthorizationDenial> {
        let snapshot = self.current_snapshot();
        if snapshot.is_device_revoked(&subscriber.principal) {
            return Err(AuthorizationDenial::Forbidden);
        }
        Ok(())
    }
}

fn parse_name<N: TryFrom<Box<str>, Error = IdentityNameError>>(
    raw: &str,
) -> Result<N, IdentityNameError> {
    N::try_from(Box::from(raw))
}
