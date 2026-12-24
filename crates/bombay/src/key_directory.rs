//! Key authority, infrastructure trust, and topic grants a mesh identity resolves against.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bombay::ports::identity::{
    AuthorityTime, DeploymentId, NodeAid, PrincipalAid, TenantId, TopicName,
    TopicPublicationBinding, VerificationEpoch,
};
use keri::Authority;
use keri_events::{SigningThreshold, SigningThresholdError, VerifyingKey};
use selo_core::{ControllerAid, InfraNodeAid, RoleIdentifierError};
use selo_verify::{VerifiedEvent, VerifiedKel, Verifier, VerifyError};

use crate::mesh_aid::{MeshAidError, controller_mesh_principal};
use crate::topics::{SeloTopic, TopicSubscriberStatus};

/// Authoritative key-resolution failure preserving staleness and unavailability distinctly.
#[derive(Debug, thiserror::Error)]
pub enum KeyLookupError {
    /// Verifier directory is temporarily unavailable (`VerificationFailure::Unavailable`).
    #[error("key directory is unavailable: {reason}")]
    Unavailable {
        /// Human-readable unavailability cause.
        reason: String,
    },
    /// Verifier directory cannot establish current evidence (`VerificationFailure::Stale`).
    #[error("key state is stale: {reason}")]
    Stale {
        /// Human-readable staleness cause.
        reason: String,
    },
    /// Transferable signer AID is unknown to the key directory.
    #[error("signer AID is unknown to the key directory")]
    UnknownAid,
    /// KEL verification failed via `selo-verify`.
    #[error("KEL verification failed: {source}")]
    InvalidKel {
        /// Underlying `selo-verify` error.
        #[source]
        source: VerifyError,
    },
    /// Transferable basic prefix (`D...`, `1AAJ...`) cannot be trusted without a KEL.
    #[error("transferable basic prefix requires a verified KEL")]
    TransferablePrefixRequiresKel,
    /// Non-transferable basic prefix (`B...`, `1AAI...`) must be pinned in `trusted_infra_roots`.
    #[error("non-transferable basic prefix belongs in trusted_infra_roots, not KEL directory")]
    NonTransferablePrefixRequiresInfraRoot,
    /// Identifier extracted from a verified KEL was refused at the mesh boundary.
    #[error("invalid KEL identifier material: {source}")]
    InvalidIdentifier {
        /// Underlying mesh identifier conversion failure.
        #[source]
        source: MeshAidError,
    },
    /// Multisig signing threshold is not yet supported for single-signature proofs.
    #[error("multisig signing threshold is not yet supported for single-signature proofs")]
    UnsupportedMultisigThreshold,
    /// Supplied signing threshold is malformed (e.g., `Simple(0)`).
    #[error("malformed signing threshold: {source}")]
    MalformedThreshold {
        /// Underlying threshold validation error.
        #[source]
        source: SigningThresholdError,
    },
    /// Candidate KEL update has a lower sequence number than recorded state.
    #[error("KEL update would roll back sequence number from {current} to {candidate}")]
    KelRollback {
        /// Recorded sequence number.
        current: u128,
        /// Candidate sequence number.
        candidate: u128,
    },
    /// Candidate KEL diverges from recorded event history at `sn`.
    #[error("KEL update conflicts at sequence number {sn}")]
    KelDuplicity {
        /// First diverging sequence number.
        sn: u128,
    },
    /// Directory epoch counter overflowed `u64::MAX`.
    #[error("verification epoch overflow")]
    EpochOverflow,
}

/// Validated key set and well-formed single-key `SigningThreshold` for a transferable AID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedKeyAuthority {
    keys: Vec<VerifyingKey<'static>>,
    threshold: SigningThreshold,
}

impl ResolvedKeyAuthority {
    /// Construct a validated [`ResolvedKeyAuthority`], enforcing `Authority::well_formed()`
    /// (blocking `SigningThreshold::Simple(0)` forgeries) and `Simple(1)`.
    ///
    /// # Errors
    /// Returns [`KeyLookupError::MalformedThreshold`] if `well_formed()` fails or
    /// [`KeyLookupError::UnsupportedMultisigThreshold`] if `threshold` is not `Simple(1)`.
    pub fn new(
        keys: Vec<VerifyingKey<'static>>,
        threshold: SigningThreshold,
    ) -> Result<Self, KeyLookupError> {
        Authority::new(&keys, &threshold)
            .well_formed()
            .map_err(|source| KeyLookupError::MalformedThreshold { source })?;
        if threshold != SigningThreshold::Simple(1) {
            return Err(KeyLookupError::UnsupportedMultisigThreshold);
        }
        Ok(Self { keys, threshold })
    }

    /// Borrow the active verifying keys.
    #[must_use]
    pub fn keys(&self) -> &[VerifyingKey<'static>] {
        &self.keys
    }

    /// Borrow the validated signing threshold.
    #[must_use]
    pub const fn threshold(&self) -> &SigningThreshold {
        &self.threshold
    }
}

/// Trust decision for a non-transferable basic prefix (`Ed25519N` / `ECDSA256r1N`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InfraTrustStatus {
    /// Pinned inside `trusted_infra_roots` (accepted with zero KEL lookup).
    Trusted,
    /// Not pinned; rejected fail-closed with [`crate::SeloIdentityError::UntrustedDeploymentRoot`].
    Untrusted,
}

/// Authority status checked when verifying `ProofPurpose::TopicPublication`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopicAuthorityStatus {
    /// Complete `TOPIC-02` binding is backed by live non-expired authority.
    Active,
    /// Complete `TOPIC-02` binding matches a grant that has reached its exclusive expiry.
    Expired,
    /// Binding is revoked, mismatched, unknown, or exceeds grant expiry.
    Denied,
}

/// Explicit `TOPIC-02` publication grant binding all fields required by Bombay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopicPublicationGrant {
    /// Deployment ID.
    pub deployment: DeploymentId,
    /// Tenant ID.
    pub tenant: TenantId,
    /// Topic name.
    pub topic: TopicName,
    /// Signing publisher node AID.
    pub publisher_node: NodeAid,
    /// Authorized publisher principal AID.
    pub principal: PrincipalAid,
    /// Authorized actor controller AID.
    pub controller: PrincipalAid,
    /// Grant issuer AID.
    pub grant_issuer: PrincipalAid,
    /// Required authority revision of `grant_issuer`.
    pub authority_revision: u64,
    /// Exclusive expiry tick of this topic grant.
    pub expires_at: AuthorityTime,
}

impl TopicPublicationGrant {
    fn status_for(
        &self,
        binding: &TopicPublicationBinding,
        now: AuthorityTime,
    ) -> TopicAuthorityStatus {
        let fields_match = self.deployment == binding.deployment
            && self.tenant == binding.tenant
            && self.topic == binding.topic
            && self.publisher_node == binding.publisher.node
            && self.principal == binding.publisher.principal
            && self.controller == binding.publisher.actor.controller
            && self.grant_issuer == binding.grant_issuer
            && self.authority_revision == binding.authority_revision
            && binding.expires_at <= self.expires_at;
        if !fields_match {
            return TopicAuthorityStatus::Denied;
        }
        if now >= self.expires_at {
            TopicAuthorityStatus::Expired
        } else {
            TopicAuthorityStatus::Active
        }
    }
}

/// Port resolving transferable peer key authority, non-transferable infra root trust,
/// verifier epoch/clock, and `TOPIC-02` publication authority.
pub trait KeyDirectory: Send + Sync + 'static {
    /// Current verification epoch of this verifier.
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if unavailable or stale.
    fn current_epoch(&self) -> Result<VerificationEpoch, KeyLookupError>;

    /// Current monotonic authority clock tick.
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if unavailable or stale.
    fn current_time(&self) -> Result<AuthorityTime, KeyLookupError>;

    /// Check whether a non-transferable [`InfraNodeAid`] is pinned in `trusted_infra_roots`.
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if trust roots cannot be checked.
    fn infra_trust(&self, aid: &InfraNodeAid) -> Result<InfraTrustStatus, KeyLookupError>;

    /// Resolve active validated key authority for a transferable AID (`E...`, `D...`, `1AAJ...`).
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if unknown, stale, unavailable, or invalid.
    fn lookup_key_authority(
        &self,
        aid: &PrincipalAid,
    ) -> Result<ResolvedKeyAuthority, KeyLookupError>;

    /// Verify authority backing a [`TopicPublicationBinding`] (default denies).
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if authority storage is unavailable or stale.
    fn topic_authority(
        &self,
        _binding: &TopicPublicationBinding,
    ) -> Result<TopicAuthorityStatus, KeyLookupError> {
        Ok(TopicAuthorityStatus::Denied)
    }

    /// Whether the infrastructure node `subscriber` holds a grant to subscribe to and replay
    /// `topic` (default fails closed).
    ///
    /// A grant is one of three conditions a subscription needs; the caller also requires
    /// [`KeyDirectory::infra_trust`] to answer [`InfraTrustStatus::Trusted`] for the node.
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if the directory cannot answer; callers deny on error.
    fn topic_subscriber(
        &self,
        _topic: SeloTopic,
        _subscriber: &InfraNodeAid,
    ) -> Result<TopicSubscriberStatus, KeyLookupError> {
        Ok(TopicSubscriberStatus::Unauthorized)
    }

    /// Hint emitted when cryptographic signature verification fails against cached keys for a
    /// transferable `aid`, allowing live directories to schedule an immediate KEL refresh
    /// without blocking verification (default no-op).
    fn on_signature_mismatch(&self, _aid: &PrincipalAid) {}
}

impl<D: KeyDirectory> KeyDirectory for Arc<D> {
    fn current_epoch(&self) -> Result<VerificationEpoch, KeyLookupError> {
        (**self).current_epoch()
    }

    fn current_time(&self) -> Result<AuthorityTime, KeyLookupError> {
        (**self).current_time()
    }

    fn infra_trust(&self, aid: &InfraNodeAid) -> Result<InfraTrustStatus, KeyLookupError> {
        (**self).infra_trust(aid)
    }

    fn lookup_key_authority(
        &self,
        aid: &PrincipalAid,
    ) -> Result<ResolvedKeyAuthority, KeyLookupError> {
        (**self).lookup_key_authority(aid)
    }

    fn topic_authority(
        &self,
        binding: &TopicPublicationBinding,
    ) -> Result<TopicAuthorityStatus, KeyLookupError> {
        (**self).topic_authority(binding)
    }

    fn topic_subscriber(
        &self,
        topic: SeloTopic,
        subscriber: &InfraNodeAid,
    ) -> Result<TopicSubscriberStatus, KeyLookupError> {
        (**self).topic_subscriber(topic, subscriber)
    }

    fn on_signature_mismatch(&self, aid: &PrincipalAid) {
        (**self).on_signature_mismatch(aid);
    }
}

/// The mesh principal a verified key event log speaks for.
///
/// A log whose prefix is a non-transferable basic prefix is refused: such an identifier is
/// its own key and belongs in `trusted_infra_roots`.
fn kel_principal(kel: &VerifiedKel) -> Result<PrincipalAid, KeyLookupError> {
    let controller =
        ControllerAid::new(kel.state().prefix().clone().into_static()).map_err(|refusal| {
            match refusal {
                RoleIdentifierError::NonTransferableController => {
                    KeyLookupError::NonTransferablePrefixRequiresInfraRoot
                }
                RoleIdentifierError::Malformed
                | RoleIdentifierError::TransferableInfraPrefix
                | RoleIdentifierError::DeviceNotSelfAddressing => {
                    KeyLookupError::InvalidIdentifier {
                        source: MeshAidError::Role { source: refusal },
                    }
                }
            }
        })?;
    controller_mesh_principal(&controller)
        .map_err(|source| KeyLookupError::InvalidIdentifier { source })
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct TopicKey {
    deployment: DeploymentId,
    tenant: TenantId,
    topic: TopicName,
    publisher_node: NodeAid,
    principal: PrincipalAid,
    controller: PrincipalAid,
}

struct VerifiedKelDirectoryState {
    epoch: VerificationEpoch,
    now: AuthorityTime,
    trusted_infra_roots: BTreeSet<InfraNodeAid>,
    kels: BTreeMap<PrincipalAid, VerifiedKel>,
    topic_grants: BTreeMap<TopicKey, TopicPublicationGrant>,
    topic_subscribers: BTreeMap<SeloTopic, BTreeSet<InfraNodeAid>>,
}

/// In-memory [`KeyDirectory`] value backed by `selo_verify::Verifier` and pinned
/// `trusted_infra_roots`.
///
/// It holds no lock: updates take `&mut self`, so whoever owns the directory decides how a
/// newer value reaches readers.
///
/// Enforces single-key `Simple(1)` thresholds, monotonic sequence numbers (blocking truncated-KEL
/// rollback), full prefix-history equality (blocking duplicity), monotonic epoch/clock updates,
/// and automatic epoch bump when an existing AID rotates.
pub struct VerifiedKelDirectory {
    verifier: Verifier,
    state: VerifiedKelDirectoryState,
}

impl VerifiedKelDirectory {
    /// Construct a new verified-KEL directory.
    #[must_use]
    pub fn new(
        verifier: Verifier,
        trusted_infra_roots: BTreeSet<InfraNodeAid>,
        initial_epoch: VerificationEpoch,
        initial_time: AuthorityTime,
    ) -> Self {
        Self {
            verifier,
            state: VerifiedKelDirectoryState {
                epoch: initial_epoch,
                now: initial_time,
                trusted_infra_roots,
                kels: BTreeMap::new(),
                topic_grants: BTreeMap::new(),
                topic_subscribers: BTreeMap::new(),
            },
        }
    }

    /// Pin an additional non-transferable infrastructure root AID.
    pub fn pin_infra_root(&mut self, root: InfraNodeAid) {
        self.state.trusted_infra_roots.insert(root);
    }

    /// Stop trusting the infrastructure root `root`.
    ///
    /// Its proofs stop verifying and its topic grants stop taking effect at once; the grants
    /// themselves stay recorded and apply again if the root is pinned again.
    pub fn unpin_infra_root(&mut self, root: &InfraNodeAid) {
        self.state.trusted_infra_roots.remove(root);
    }

    /// Verify and register (or monotonically advance) a standalone KEL stream.
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if KEL verification, threshold validation, rollback checks,
    /// duplicity checks, or epoch advancement fail.
    pub fn register_kel(&mut self, stream: &[u8]) -> Result<PrincipalAid, KeyLookupError> {
        let kel = self
            .verifier
            .verify_kel_stream(stream)
            .map_err(|source| KeyLookupError::InvalidKel { source })?;
        self.insert_verified_kel(kel)
    }

    /// Verify and register (or monotonically advance) a delegated KEL stream (`dip`/`drt`)
    /// anchored against an authoritative delegator already registered in this directory.
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if the delegator is unknown or divergent, or if KEL
    /// verification, threshold validation, rollback checks, duplicity checks, or epoch
    /// advancement fail.
    pub fn register_delegated_kel(
        &mut self,
        stream: &[u8],
        delegator: &VerifiedKel,
    ) -> Result<PrincipalAid, KeyLookupError> {
        let delegator_aid = kel_principal(delegator)?;
        let authoritative_delegator = {
            let existing = self
                .state
                .kels
                .get(&delegator_aid)
                .ok_or(KeyLookupError::UnknownAid)?;
            let existing_sn = existing.state().sn().value();
            let supplied_sn = delegator.state().sn().value();
            if supplied_sn < existing_sn {
                return Err(KeyLookupError::KelRollback {
                    current: existing_sn,
                    candidate: supplied_sn,
                });
            }
            if supplied_sn > existing_sn {
                return Err(KeyLookupError::Stale {
                    reason: format!(
                        "registered delegator sn {existing_sn} is behind supplied delegator sn {supplied_sn}"
                    ),
                });
            }
            for sn in 0..=existing_sn {
                let prev_coord = existing.event_at(sn).map(VerifiedEvent::coordinate);
                let next_coord = delegator.event_at(sn).map(VerifiedEvent::coordinate);
                if prev_coord != next_coord {
                    return Err(KeyLookupError::KelDuplicity { sn });
                }
            }
            existing.clone()
        };
        let kel = self
            .verifier
            .verify_delegated_kel_stream(stream, &authoritative_delegator)
            .map_err(|source| KeyLookupError::InvalidKel { source })?;
        self.insert_verified_kel(kel)
    }

    fn insert_verified_kel(&mut self, kel: VerifiedKel) -> Result<PrincipalAid, KeyLookupError> {
        let view = kel.state();
        let keys: Vec<VerifyingKey<'static>> = view
            .keys()
            .iter()
            .map(|vk| VerifyingKey::from_matter(vk.as_matter().clone().into_static()))
            .collect();
        let threshold = view.threshold().clone();
        let aid = kel_principal(&kel)?;
        let candidate_sn = view.sn().value();

        let state = &mut self.state;
        if let Some(existing) = state.kels.get(&aid) {
            let existing_sn = existing.state().sn().value();
            if candidate_sn < existing_sn {
                return Err(KeyLookupError::KelRollback {
                    current: existing_sn,
                    candidate: candidate_sn,
                });
            }
            for sn in 0..=existing_sn {
                let prev_coord = existing.event_at(sn).map(VerifiedEvent::coordinate);
                let next_coord = kel.event_at(sn).map(VerifiedEvent::coordinate);
                if prev_coord != next_coord {
                    return Err(KeyLookupError::KelDuplicity { sn });
                }
            }
            if candidate_sn > existing_sn {
                let bumped = state
                    .epoch
                    .0
                    .checked_add(1)
                    .ok_or(KeyLookupError::EpochOverflow)?;
                state.epoch = VerificationEpoch(bumped);
                // Commit the verified advancement BEFORE threshold validation so rotating
                // into multisig/abandoned immediately invalidates the superseded key.
                state.kels.insert(aid.clone(), kel);
            }
            let _authority = ResolvedKeyAuthority::new(keys, threshold)?;
            return Ok(aid);
        }
        let _authority = ResolvedKeyAuthority::new(keys, threshold)?;
        state.kels.insert(aid.clone(), kel);
        Ok(aid)
    }

    /// Grant explicit `TOPIC-02` publication authority for all bound fields.
    pub fn grant_topic_authority(&mut self, grant: TopicPublicationGrant) {
        let key = TopicKey {
            deployment: grant.deployment.clone(),
            tenant: grant.tenant.clone(),
            topic: grant.topic.clone(),
            publisher_node: grant.publisher_node.clone(),
            principal: grant.principal.clone(),
            controller: grant.controller.clone(),
        };
        self.state.topic_grants.insert(key, grant);
    }

    /// Revoke a `TOPIC-02` publication grant for one exact publisher identity key.
    pub fn revoke_topic_authority(
        &mut self,
        deployment: &DeploymentId,
        tenant: &TenantId,
        topic: &TopicName,
        publisher_node: &NodeAid,
        principal: &PrincipalAid,
        controller: &PrincipalAid,
    ) {
        let key = TopicKey {
            deployment: deployment.clone(),
            tenant: tenant.clone(),
            topic: topic.clone(),
            publisher_node: publisher_node.clone(),
            principal: principal.clone(),
            controller: controller.clone(),
        };
        self.state.topic_grants.remove(&key);
    }

    /// Grant the infrastructure node `subscriber` subscription to and replay of `topic`.
    ///
    /// Every Selo topic carries deployment-wide traffic, so only an infrastructure node can
    /// hold a grant, and the grant takes effect only while that node is a pinned root.
    pub fn grant_topic_subscriber(&mut self, topic: SeloTopic, subscriber: InfraNodeAid) {
        self.state
            .topic_subscribers
            .entry(topic)
            .or_default()
            .insert(subscriber);
    }

    /// Withdraw `subscriber`'s authorization for `topic`.
    pub fn revoke_topic_subscriber(&mut self, topic: SeloTopic, subscriber: &InfraNodeAid) {
        if let Some(subscribers) = self.state.topic_subscribers.get_mut(&topic) {
            subscribers.remove(subscriber);
        }
    }

    /// Monotonically advance the verification epoch (`next >= current`).
    ///
    /// # Errors
    /// Returns [`KeyLookupError::Stale`] if `next` moves backward.
    pub fn advance_epoch(&mut self, next: VerificationEpoch) -> Result<(), KeyLookupError> {
        let state = &mut self.state;
        if next.0 < state.epoch.0 {
            return Err(KeyLookupError::Stale {
                reason: "verification epoch cannot move backward".to_owned(),
            });
        }
        state.epoch = next;
        Ok(())
    }

    /// Monotonically advance the authority clock (`next >= current`).
    ///
    /// # Errors
    /// Returns [`KeyLookupError::Stale`] if `next` moves backward.
    pub fn advance_time(&mut self, next: AuthorityTime) -> Result<(), KeyLookupError> {
        let state = &mut self.state;
        if next < state.now {
            return Err(KeyLookupError::Stale {
                reason: "authority clock cannot move backward".to_owned(),
            });
        }
        state.now = next;
        Ok(())
    }
}

impl KeyDirectory for VerifiedKelDirectory {
    fn current_epoch(&self) -> Result<VerificationEpoch, KeyLookupError> {
        Ok(self.state.epoch)
    }

    fn current_time(&self) -> Result<AuthorityTime, KeyLookupError> {
        Ok(self.state.now)
    }

    fn infra_trust(&self, aid: &InfraNodeAid) -> Result<InfraTrustStatus, KeyLookupError> {
        let state = &self.state;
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
        let state = &self.state;
        let kel = state.kels.get(aid).ok_or(KeyLookupError::UnknownAid)?;
        let view = kel.state();
        let keys: Vec<VerifyingKey<'static>> = view
            .keys()
            .iter()
            .map(|vk| VerifyingKey::from_matter(vk.as_matter().clone().into_static()))
            .collect();
        ResolvedKeyAuthority::new(keys, view.threshold().clone())
    }

    fn topic_authority(
        &self,
        binding: &TopicPublicationBinding,
    ) -> Result<TopicAuthorityStatus, KeyLookupError> {
        let state = &self.state;
        let key = TopicKey {
            deployment: binding.deployment.clone(),
            tenant: binding.tenant.clone(),
            topic: binding.topic.clone(),
            publisher_node: binding.publisher.node.clone(),
            principal: binding.publisher.principal.clone(),
            controller: binding.publisher.actor.controller.clone(),
        };
        let Some(grant) = state.topic_grants.get(&key) else {
            return Ok(TopicAuthorityStatus::Denied);
        };
        Ok(grant.status_for(binding, state.now))
    }

    fn topic_subscriber(
        &self,
        topic: SeloTopic,
        subscriber: &InfraNodeAid,
    ) -> Result<TopicSubscriberStatus, KeyLookupError> {
        let granted = self.state.trusted_infra_roots.contains(subscriber)
            && self
                .state
                .topic_subscribers
                .get(&topic)
                .is_some_and(|subscribers| subscribers.contains(subscriber));
        Ok(if granted {
            TopicSubscriberStatus::Authorized
        } else {
            TopicSubscriberStatus::Unauthorized
        })
    }
}
