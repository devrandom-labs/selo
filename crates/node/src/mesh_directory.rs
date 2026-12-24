//! Live per-node mesh key directory, lock-free snapshot reader, bounded unknown-AID hint
//! actor, host-signed delegation grants, and role-scoped [`NodeMeshAuthority`] (`H1`–`H8`,
//! `R2-H1`–`R2-H3`, `R3-H1`–`R3-H2`, `R4-H1`).

mod authority;
mod coordinator;
mod grants;
mod records;
mod refresh;

use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, ready};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bombay::actors::external::{Outcome, Service};
use bombay::ports::identity::{
    AuthorityTime, PrincipalAid, TopicPublicationBinding, VerificationEpoch,
};
use bombay::prelude::{ActorRef, StopOnShutdown};
use bombay::remote::RevocationFloorState;
use selo_actors::{
    MailboxOwnerRefusal, ResolveDeviceController, ResolvedWitnessKel, StoreFault, WitnessTailStatus,
};
use selo_bombay::{
    InfraTrustStatus, KeyDirectory, KeyLookupError, ResolvedKeyAuthority, SeloTopic,
    TopicAuthorityStatus, TopicPublicationGrant, TopicSubscriberStatus,
};
use selo_core::{CesrFrame, ControllerAid, DeviceNodeAid, InfraNodeAid};
use tokio::sync::watch;

pub use self::authority::{NodeAuthorityConfig, NodeMeshAuthority};
pub use self::coordinator::{
    CommitVerifiedLayers, DirectoryWithdrawalOutcome, MeshDirectoryActor, MeshDirectoryHandle,
    MeshDirectoryWriter,
};
pub use self::grants::{
    FileDelegationSource, GrantBundleError, IssueGrantSpec, SignedGrantBundle,
    SignedGrantChainRecord, TopicIssuerRecord, encode_grant_chain, issue_signed_grant,
    save_grant_bundle,
};
pub use self::records::{
    FjallMeshDirectoryStore, KelPersistOutcome, LoadedDirectoryState, PendingDeviceTombstone,
    PersistedVerifiedKel, TerminalDeviceRevocation, principal_of_controller,
};
pub use self::refresh::{
    DeviceWithdrawalCoordinator, DirectoryRefreshActor, DirectoryRefreshResult,
    DirectoryRefresherHandle, DirectorySyncWorker, PeriodicDirectoryRefresher,
    QuorumRegistrarKeyStates, UnknownAidHint, UnknownAidHintActor,
    reconcile_bada_withdrawals_on_startup,
};

/// Maximum in-memory transferable KEL entries retained in [`MeshDirectorySnapshot`].
const MAX_DIRECTORY_ENTRIES: usize = 16_384;

/// Current wall-clock [`AuthorityTime`] in whole Unix seconds (`H1`).
#[must_use]
pub fn unix_authority_now() -> AuthorityTime {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    AuthorityTime(secs)
}

/// One live verified KEL entry held in [`MeshDirectorySnapshot`].
#[derive(Clone, Debug)]
pub struct LiveDirectoryEntry {
    /// Durable compact KEL record and pooled receipts.
    pub persisted: PersistedVerifiedKel,
    /// Pre-validated signing authority for hot-path verification (`M1`).
    pub authority: Option<ResolvedKeyAuthority>,
    /// In-memory last confirmation timestamp (`Item #4`: never rewritten on disk per refresh).
    pub verified_at: Option<AuthorityTime>,
    /// Latest witness tail status observed for this identifier.
    pub tail_status: WitnessTailStatus,
}

/// Immutable in-memory snapshot published by [`MeshDirectoryActor`] to all hot-path readers.
#[derive(Clone, Debug, Default)]
pub struct MeshDirectorySnapshot {
    /// Verified transferable entries indexed by [`PrincipalAid`].
    pub entries_by_principal: BTreeMap<PrincipalAid, LiveDirectoryEntry>,
    /// Verified transferable entries indexed by [`ControllerAid`].
    pub entries_by_controller: BTreeMap<ControllerAid, LiveDirectoryEntry>,
    /// Delegated device -> controller ownership resolved from verified `dip` KELs (`H4`).
    pub device_controllers: BTreeMap<DeviceNodeAid, ControllerAid>,
    /// Terminal device revocations indexed by [`PrincipalAid`] (`R2-H3`, `R2-M1`, Low #1).
    pub revoked_devices: BTreeMap<PrincipalAid, TerminalDeviceRevocation>,
    /// Pending cross-controller-safe cut tombstones waiting for device KEL arrival (`R2-H3`).
    pub pending_tombstones: BTreeSet<PendingDeviceTombstone>,
    /// Whether this node's Bombay principal revocation floor table still distinguishes
    /// individual principals or has overflowed to its fail-closed shared floor (`B18`).
    pub revocation_floor_state: RevocationFloorState,
}

impl MeshDirectorySnapshot {
    /// Build an initial snapshot from durable [`LoadedDirectoryState`].
    ///
    /// Persisted entries start with `verified_at = None` (`Item #4`) until confirmed against
    /// the live witness pool, while terminal revocations are active immediately on boot.
    #[must_use]
    pub fn from_loaded(
        loaded: LoadedDirectoryState,
        initial_verified_at: Option<AuthorityTime>,
    ) -> Self {
        let mut snapshot = Self {
            entries_by_principal: BTreeMap::new(),
            entries_by_controller: BTreeMap::new(),
            device_controllers: BTreeMap::new(),
            revoked_devices: loaded.revoked_devices,
            pending_tombstones: loaded.pending_tombstones,
            revocation_floor_state: RevocationFloorState::Exact,
        };
        for persisted in loaded.kels.into_values() {
            snapshot.insert_entry(persisted, initial_verified_at, WitnessTailStatus::Clean);
        }
        snapshot
    }

    /// Whether `principal` has been terminally revoked by its true delegator.
    #[must_use]
    pub fn is_device_revoked(&self, principal: &PrincipalAid) -> bool {
        self.revoked_devices.contains_key(principal)
    }

    /// Collect persisted pooled receipts for `subject` and its delegator ancestry only (`M10`),
    /// avoiding O(N) cloning of the full directory on every witness-pool resolution.
    #[must_use]
    pub fn seeded_receipts_for(
        &self,
        subject: &ControllerAid,
    ) -> BTreeMap<ControllerAid, Vec<CesrFrame>> {
        let mut seeded = BTreeMap::new();
        let mut cursor = Some(subject.clone());
        for _depth in 0..=4 {
            let Some(aid) = cursor.take() else {
                break;
            };
            if seeded.contains_key(&aid) {
                break;
            }
            let Some(entry) = self.entries_by_controller.get(&aid) else {
                break;
            };
            if !entry.persisted.pooled_receipts.is_empty() {
                seeded.insert(aid, entry.persisted.pooled_receipts.clone());
            }
            cursor.clone_from(&entry.persisted.delegator);
        }
        seeded
    }

    /// Collect all persisted pooled receipts across known subjects for seeding resolutions (`R3-H1`).
    #[must_use]
    pub fn seeded_receipts_map(&self) -> BTreeMap<ControllerAid, Vec<CesrFrame>> {
        self.entries_by_controller
            .iter()
            .filter(|(_aid, entry)| !entry.persisted.pooled_receipts.is_empty())
            .map(|(aid, entry)| (aid.clone(), entry.persisted.pooled_receipts.clone()))
            .collect()
    }

    /// All currently known transferable subjects for periodic background refresh (`R2-H2`).
    #[must_use]
    pub fn known_subjects(&self) -> Vec<ControllerAid> {
        self.entries_by_controller.keys().cloned().collect()
    }

    pub(crate) fn insert_entry(
        &mut self,
        persisted: PersistedVerifiedKel,
        verified_at: Option<AuthorityTime>,
        tail_status: WitnessTailStatus,
    ) {
        if !self.entries_by_controller.contains_key(&persisted.subject)
            && self.entries_by_controller.len() >= MAX_DIRECTORY_ENTRIES
        {
            // Evict the oldest unrevoked entry to bound memory strictly.
            let evict_aid = self
                .entries_by_controller
                .iter()
                .filter(|(aid, _)| {
                    principal_of_controller(aid)
                        .is_none_or(|p| !self.revoked_devices.contains_key(&p))
                })
                .min_by_key(|(_, entry)| entry.verified_at.map_or(0, |t| t.0))
                .map(|(aid, _)| aid.clone());
            if let Some(evict_aid) = evict_aid {
                self.entries_by_controller.remove(&evict_aid);
                if let Some(principal) = principal_of_controller(&evict_aid) {
                    self.entries_by_principal.remove(&principal);
                }
                if let Ok(device) = DeviceNodeAid::parse(&evict_aid.to_qb64()) {
                    self.device_controllers.remove(&device);
                }
            }
        }
        let authority = persisted.key_authority();
        let subject = persisted.subject.clone();
        if let Some(delegator) = &persisted.delegator
            && let Ok(device) = DeviceNodeAid::parse(&subject.to_qb64())
        {
            self.device_controllers.insert(device, delegator.clone());
        }
        let entry = LiveDirectoryEntry {
            persisted,
            authority,
            verified_at,
            tail_status,
        };
        let principal = principal_of_controller(&subject);
        self.entries_by_controller.insert(subject, entry.clone());
        if let Some(principal) = principal {
            self.entries_by_principal.insert(principal, entry);
        }
    }

    pub(crate) fn mark_confirmed(
        &mut self,
        subject: &ControllerAid,
        confirmed_at: AuthorityTime,
        tail_status: WitnessTailStatus,
    ) {
        if let Some(entry) = self.entries_by_controller.get_mut(subject) {
            entry.verified_at = Some(confirmed_at);
            entry.tail_status = tail_status;
        }
        if let Some(principal) = principal_of_controller(subject)
            && let Some(entry) = self.entries_by_principal.get_mut(&principal)
        {
            entry.verified_at = Some(confirmed_at);
            entry.tail_status = tail_status;
        }
    }
}

/// Static deployment-wide trust and topic grants paired with a live [`MeshDirectorySnapshot`].
#[derive(Clone, Debug)]
pub struct LiveDirectoryConfig {
    /// Fixed deployment-wide verification epoch (`H1`: never bumped per KEL rotation).
    pub verification_epoch: VerificationEpoch,
    /// Pinned non-transferable infrastructure root AIDs.
    pub trusted_infra_roots: BTreeSet<InfraNodeAid>,
    /// Explicit `TOPIC-02` publication grants.
    pub topic_grants: Vec<TopicPublicationGrant>,
    /// Infrastructure nodes authorized to subscribe to each [`SeloTopic`].
    pub topic_subscribers: BTreeMap<SeloTopic, BTreeSet<InfraNodeAid>>,
    /// Maximum age of an in-memory verified record before returning [`KeyLookupError::Stale`].
    pub max_record_age: Duration,
}

/// Late-bound non-blocking sender forwarding `UnknownAid` hints into [`UnknownAidHintActor`]
/// (`R3-M1`, Items #2 & #3).
pub type HintSenderSlot = Arc<OnceLock<ActorRef<StopOnShutdown<UnknownAidHintActor>>>>;

/// Production [`KeyDirectory`] serving hot-path proof verification from an immutable
/// `Arc<MeshDirectorySnapshot>` with zero disk I/O and zero `Mutex`/`RwLock` (`H1`, `M1`, `R3-M1`).
#[derive(Clone)]
pub struct LiveKeyDirectory {
    config: Arc<LiveDirectoryConfig>,
    snapshot_rx: watch::Receiver<Arc<MeshDirectorySnapshot>>,
    hint_sender: HintSenderSlot,
}

impl LiveKeyDirectory {
    /// Construct a [`LiveKeyDirectory`] reading from `snapshot_rx`.
    #[must_use]
    pub fn new(
        config: LiveDirectoryConfig,
        snapshot_rx: watch::Receiver<Arc<MeshDirectorySnapshot>>,
    ) -> Self {
        Self {
            config: Arc::new(config),
            snapshot_rx,
            hint_sender: Arc::new(OnceLock::new()),
        }
    }

    /// Borrow the late-bound hint sender slot wired to [`UnknownAidHintActor`] right after startup.
    #[must_use]
    pub fn hint_sender_slot(&self) -> HintSenderSlot {
        Arc::clone(&self.hint_sender)
    }

    /// Borrow a clone of the current immutable [`MeshDirectorySnapshot`], dropping the
    /// `watch::Receiver` read guard immediately (`Low #2`).
    #[must_use]
    pub fn current_snapshot(&self) -> Arc<MeshDirectorySnapshot> {
        Arc::clone(&self.snapshot_rx.borrow())
    }

    fn notify_unknown(&self, aid: &PrincipalAid) {
        if let Some(sender) = self.hint_sender.get()
            && let Ok(subject) = ControllerAid::parse(&aid.to_string())
        {
            let _ = sender.try_send(UnknownAidHint { subject });
        }
    }
}

impl KeyDirectory for LiveKeyDirectory {
    fn current_epoch(&self) -> Result<VerificationEpoch, KeyLookupError> {
        Ok(self.config.verification_epoch)
    }

    fn current_time(&self) -> Result<AuthorityTime, KeyLookupError> {
        Ok(unix_authority_now())
    }

    fn infra_trust(&self, aid: &InfraNodeAid) -> Result<InfraTrustStatus, KeyLookupError> {
        Ok(if self.config.trusted_infra_roots.contains(aid) {
            InfraTrustStatus::Trusted
        } else {
            InfraTrustStatus::Untrusted
        })
    }

    fn lookup_key_authority(
        &self,
        aid: &PrincipalAid,
    ) -> Result<ResolvedKeyAuthority, KeyLookupError> {
        // Clone Arc and immediately drop watch::Ref before checking keys (Low #2).
        let snapshot = self.current_snapshot();
        let Some(entry) = snapshot.entries_by_principal.get(aid) else {
            self.notify_unknown(aid);
            return Err(KeyLookupError::UnknownAid);
        };
        let now = unix_authority_now();
        let max_age_secs = self.config.max_record_age.as_secs();
        // Treat missing verification timestamp OR backwards wall-clock jump (`now < ts`) as stale.
        let stale = entry
            .verified_at
            .is_none_or(|ts| now.0.checked_sub(ts.0).is_none_or(|age| age > max_age_secs));
        if stale && !snapshot.is_device_revoked(aid) {
            self.notify_unknown(aid);
            return Err(KeyLookupError::Stale {
                reason:
                    "directory key record exceeded max_record_age and awaits witness confirmation"
                        .to_owned(),
            });
        }
        entry
            .authority
            .clone()
            .ok_or(KeyLookupError::UnsupportedMultisigThreshold)
    }

    fn on_signature_mismatch(&self, aid: &PrincipalAid) {
        self.notify_unknown(aid);
    }

    fn topic_authority(
        &self,
        binding: &TopicPublicationBinding,
    ) -> Result<TopicAuthorityStatus, KeyLookupError> {
        let now = unix_authority_now();
        for grant in &self.config.topic_grants {
            let fields_match = grant.deployment == binding.deployment
                && grant.tenant == binding.tenant
                && grant.topic == binding.topic
                && grant.publisher_node == binding.publisher.node
                && grant.principal == binding.publisher.principal
                && grant.controller == binding.publisher.actor.controller
                && grant.grant_issuer == binding.grant_issuer
                && grant.authority_revision == binding.authority_revision
                && binding.expires_at <= grant.expires_at;
            if fields_match {
                return Ok(if now >= grant.expires_at {
                    TopicAuthorityStatus::Expired
                } else {
                    TopicAuthorityStatus::Active
                });
            }
        }
        Ok(TopicAuthorityStatus::Denied)
    }

    fn topic_subscriber(
        &self,
        topic: SeloTopic,
        subscriber: &InfraNodeAid,
    ) -> Result<TopicSubscriberStatus, KeyLookupError> {
        let granted = self.config.trusted_infra_roots.contains(subscriber)
            && self
                .config
                .topic_subscribers
                .get(&topic)
                .is_some_and(|allowed| allowed.contains(subscriber));
        Ok(if granted {
            TopicSubscriberStatus::Authorized
        } else {
            TopicSubscriberStatus::Unauthorized
        })
    }
}

/// Resolves `DeviceNodeAid -> ControllerAid` dynamically from [`MeshDirectorySnapshot`]
/// for [`selo_actors::DeviceMailboxActor`] (`H4`, zero hardcoded maps).
#[derive(Clone)]
pub struct LiveDeviceControllers {
    snapshot_rx: watch::Receiver<Arc<MeshDirectorySnapshot>>,
}

impl LiveDeviceControllers {
    /// Construct a device-controller resolver backed by `snapshot_rx`.
    #[must_use]
    pub const fn new(snapshot_rx: watch::Receiver<Arc<MeshDirectorySnapshot>>) -> Self {
        Self { snapshot_rx }
    }
}

impl Service<ResolveDeviceController, StoreFault> for LiveDeviceControllers {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    fn run(
        service: Self,
        operation: ResolveDeviceController,
    ) -> impl Future<Output = Outcome<ResolveDeviceController, StoreFault>> + Send + 'static {
        let snapshot = Arc::clone(&service.snapshot_rx.borrow());
        ready(match snapshot.device_controllers.get(&operation.device) {
            Some(owner) => Outcome::Completed(owner.clone()),
            None => Outcome::Rejected {
                operation,
                reason: MailboxOwnerRefusal::UnknownDevice,
            },
        })
    }
}

/// Extract the [`ControllerAid`] subject from a verified [`ResolvedWitnessKel`].
pub(crate) fn resolved_subject(resolved: &ResolvedWitnessKel) -> Option<ControllerAid> {
    ControllerAid::new(resolved.verified.state().prefix().clone().into_static()).ok()
}
