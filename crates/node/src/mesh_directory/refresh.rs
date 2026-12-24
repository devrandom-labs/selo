//! Witness-quorum directory synchronization (`DirectorySyncWorker`), Registrar key-state and
//! withdrawal services (`QuorumRegistrarKeyStates`, `DeviceWithdrawalCoordinator`),
//! rate-capped [`UnknownAidHintActor`] (`R3-M1`, Item #3), pure-Bombay [`Periodic`]
//! [`DirectoryRefreshActor`] (`R2-H2`), and startup BADA reconciliation.

use std::collections::{BTreeMap, BTreeSet};
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bombay::MailboxCapacity;
use bombay::actors::external::{AsyncRequest, Outcome, Service};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, OwnedItem, SendLayer, User,
};
use bombay::durable::{OutboxStreamAddressing, ProtocolName, ReadOnlyEntities};
use bombay::prelude::{ActorRef, LocalCallError, MailAddr, StopOnShutdown};
use bombay::remote::MeshIdentity;
use bombay::timing::Periodic;
use bombay::{Reply, ReplyToCaller};
use futures_util::TryStreamExt;
use mnesis_store::RawEventStore;
use mnesis_store::inbox::PolicyInbox;
use selo_actors::{
    BadaDirectoryEntity, BadaDirectoryId, DirectoryGrant, DirectoryStanding, KelCborCodec,
    RecordDeviceWithdrawal, ResolveControllerKeyState, ResolvedControllerState, StoreFault,
    WitnessPoolClient,
};
use selo_core::ControllerAid;
use tokio::sync::watch;

use crate::storage::{BADA_DIRECTORY_STREAM_FAMILY, NodeStorageFault};

use super::MeshDirectorySnapshot;
use super::coordinator::MeshDirectoryHandle;

const UNKNOWN_HINT_COOLDOWN: Duration = Duration::from_secs(2);
const GLOBAL_HINT_WINDOW: Duration = Duration::from_secs(10);
const MAX_GLOBAL_HINTS_PER_WINDOW: usize = 64;
const MAX_COOLDOWN_ENTRIES: usize = 1_024;

/// Summary of one bounded background refresh sweep across known active subjects (`R2-H2`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DirectoryRefreshResult {
    /// Number of known subjects refreshed or confirmed.
    pub refreshed: u64,
    /// Number of known subjects whose witness refresh failed or conflicted.
    pub failed: u64,
}

/// Asynchronous witness-quorum resolution + directory commit `Service` used by
/// [`QuorumRegistrarKeyStates`], [`UnknownAidHintActor`], and [`DirectoryRefreshActor`].
pub struct DirectorySyncWorker<Id: MeshIdentity + 'static> {
    witness_pool: WitnessPoolClient<Id>,
    snapshot_rx: watch::Receiver<Arc<MeshDirectorySnapshot>>,
    directory: MeshDirectoryHandle,
}

impl<Id: MeshIdentity + 'static> Clone for DirectorySyncWorker<Id> {
    fn clone(&self) -> Self {
        Self {
            witness_pool: self.witness_pool.clone(),
            snapshot_rx: self.snapshot_rx.clone(),
            directory: self.directory.clone(),
        }
    }
}

impl<Id: MeshIdentity + 'static> DirectorySyncWorker<Id> {
    /// Construct a sync worker resolving against `witness_pool` and committing into `directory`.
    #[must_use]
    pub const fn new(
        witness_pool: WitnessPoolClient<Id>,
        snapshot_rx: watch::Receiver<Arc<MeshDirectorySnapshot>>,
        directory: MeshDirectoryHandle,
    ) -> Self {
        Self {
            witness_pool,
            snapshot_rx,
            directory,
        }
    }

    /// Resolve `subject` (and every delegator layer) against the live witness pool seeded
    /// with persisted pooled receipts (`R3-H1`), then commit all layers into [`MeshDirectoryHandle`].
    ///
    /// # Errors
    /// Returns [`StoreFault`] if quorum resolution fails or conflicts with persisted history.
    pub async fn sync_subject(
        &self,
        subject: &ControllerAid,
    ) -> Result<ResolvedControllerState, StoreFault> {
        let seeds = {
            let snapshot = Arc::clone(&self.snapshot_rx.borrow());
            snapshot.seeded_receipts_for(subject)
        };
        let layers = self
            .witness_pool
            .resolve_all_layers_with_seeds(subject, &seeds)
            .await
            .map_err(StoreFault::new)?;
        self.directory.commit_layers(layers).await
    }

    /// Refresh all currently known active subjects with bounded sequential pacing (`R2-H2`).
    pub async fn refresh_all_known(&self) -> DirectoryRefreshResult {
        let subjects = {
            let snapshot = Arc::clone(&self.snapshot_rx.borrow());
            snapshot.known_subjects()
        };
        let mut summary = DirectoryRefreshResult::default();
        for subject in subjects {
            if self.sync_subject(&subject).await.is_ok() {
                if let Some(next) = summary.refreshed.checked_add(1) {
                    summary.refreshed = next;
                }
            } else if let Some(next) = summary.failed.checked_add(1) {
                summary.failed = next;
            }
        }
        summary
    }
}

/// Registrar key-state resolver backed by live witness quorum resolution and the single-writer
/// [`MeshDirectoryHandle`] (`R3-H1`, `R3-H2`, `R4-H1`).
pub struct QuorumRegistrarKeyStates<Id: MeshIdentity + 'static> {
    worker: DirectorySyncWorker<Id>,
}

impl<Id: MeshIdentity + 'static> Clone for QuorumRegistrarKeyStates<Id> {
    fn clone(&self) -> Self {
        Self {
            worker: self.worker.clone(),
        }
    }
}

impl<Id: MeshIdentity + 'static> QuorumRegistrarKeyStates<Id> {
    /// Resolve Registrar key states through `worker`.
    #[must_use]
    pub const fn new(worker: DirectorySyncWorker<Id>) -> Self {
        Self { worker }
    }
}

impl<Id: MeshIdentity + 'static> Service<ResolveControllerKeyState, StoreFault>
    for QuorumRegistrarKeyStates<Id>
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        service: Self,
        operation: ResolveControllerKeyState,
    ) -> Outcome<ResolveControllerKeyState, StoreFault> {
        match service.worker.sync_subject(&operation.controller).await {
            Ok(resolved) => Outcome::Completed(resolved),
            Err(reason) => Outcome::Uncertain { operation, reason },
        }
    }
}

/// Registrar revocation sink routing `/end/role/cut` device withdrawals into
/// [`MeshDirectoryHandle::record_withdrawal`] (`R2-H3`, `R2-M1`).
#[derive(Clone, Debug)]
pub struct DeviceWithdrawalCoordinator {
    directory: MeshDirectoryHandle,
}

impl DeviceWithdrawalCoordinator {
    /// Construct a withdrawal coordinator backed by `directory`.
    #[must_use]
    pub const fn new(directory: MeshDirectoryHandle) -> Self {
        Self { directory }
    }
}

impl Service<RecordDeviceWithdrawal, StoreFault> for DeviceWithdrawalCoordinator {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        service: Self,
        operation: RecordDeviceWithdrawal,
    ) -> Outcome<RecordDeviceWithdrawal, StoreFault> {
        match service
            .directory
            .record_withdrawal(operation.controller.clone(), operation.device.clone())
            .await
        {
            Ok(_outcome) => Outcome::Completed(()),
            Err(reason) => Outcome::Uncertain { operation, reason },
        }
    }
}

/// One-way hint asking [`UnknownAidHintActor`] to resolve an unseen or stale transferable AID
/// (`R3-M1`, Items #2 & #3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnknownAidHint {
    /// Transferable AID to resolve against the witness quorum.
    pub subject: ControllerAid,
}

impl OwnedItem for UnknownAidHint {
    type Accepted = ();
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

impl<Id: MeshIdentity + 'static> Service<UnknownAidHint, StoreFault> for DirectorySyncWorker<Id> {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(worker: Self, operation: UnknownAidHint) -> Outcome<UnknownAidHint, StoreFault> {
        match worker.sync_subject(&operation.subject).await {
            Ok(_resolved) => Outcome::Completed(()),
            Err(reason) => Outcome::Rejected { operation, reason },
        }
    }
}

type HintOutcome = Outcome<UnknownAidHint, StoreFault>;
type HintEvent = EventLayer<HintOutcome, User<MailAddr, UnknownAidHint>>;
type HintSends = InterpreterRequests<AsyncRequest<UnknownAidHint, StoreFault>>;

/// Separate bounded, rate-capped actor handling `UnknownAid` and `WitnessReceipted` hints so
/// unauthenticated hint floods can never crowd out revocations in [`MeshDirectoryHandle`]
/// (`R3-M1`, Item #3).
pub struct UnknownAidHintActor {
    max_in_flight: usize,
    in_flight: usize,
    clock: fn() -> Instant,
    window_start: Instant,
    window_count: usize,
    cooldowns: BTreeMap<ControllerAid, Instant>,
}

impl UnknownAidHintActor {
    /// Create a hint actor allowing at most `max_in_flight` concurrent witness resolutions.
    #[must_use]
    pub fn new(max_in_flight: MailboxCapacity) -> Self {
        Self::with_clock(max_in_flight, Instant::now)
    }

    /// Create a hint actor stamped by an explicit monotonic `clock` (zero ambient clock inside
    /// actor transitions).
    #[must_use]
    pub fn with_clock(max_in_flight: MailboxCapacity, clock: fn() -> Instant) -> Self {
        Self {
            max_in_flight: max_in_flight.get(),
            in_flight: 0,
            clock,
            window_start: clock(),
            window_count: 0,
            cooldowns: BTreeMap::new(),
        }
    }

    fn admit_hint(&mut self, subject: &ControllerAid, now: Instant) -> bool {
        if self.in_flight >= self.max_in_flight {
            return false;
        }
        if now.duration_since(self.window_start) >= GLOBAL_HINT_WINDOW {
            self.window_start = now;
            self.window_count = 0;
        }
        if self.window_count >= MAX_GLOBAL_HINTS_PER_WINDOW {
            return false;
        }
        if let Some(last) = self.cooldowns.get(subject)
            && now.duration_since(*last) < UNKNOWN_HINT_COOLDOWN
        {
            return false;
        }
        if self.cooldowns.len() >= MAX_COOLDOWN_ENTRIES {
            self.evict_stale_cooldowns(now);
        }
        if self.cooldowns.len() >= MAX_COOLDOWN_ENTRIES
            && let Some(oldest_key) = self.cooldowns.keys().next().cloned()
        {
            self.cooldowns.remove(&oldest_key);
        }
        self.cooldowns.insert(subject.clone(), now);
        if let Some(next_window) = self.window_count.checked_add(1) {
            self.window_count = next_window;
        }
        if let Some(next_flight) = self.in_flight.checked_add(1) {
            self.in_flight = next_flight;
        }
        true
    }

    fn evict_stale_cooldowns(&mut self, now: Instant) {
        self.cooldowns
            .retain(|_aid, ts| now.duration_since(*ts) < UNKNOWN_HINT_COOLDOWN);
    }
}

impl BehaviorBase for UnknownAidHintActor {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl Behavior for UnknownAidHintActor {
    type Protocol = MessageProtocol<MailAddr, UnknownAidHint>;
    type Event = HintEvent;
    type Sends = HintSends;
    type Ph = Never;
    type Birth = NoBirths;
    type Error = Never;

    fn init(&mut self, _: InitializationTurn) -> BehaviorActed<Self> {
        Ok(Actions::cont())
    }

    fn transition(&mut self, _: ActiveTurn, event: Self::Event) -> BehaviorActed<Self> {
        let mut actions = Actions::cont();
        match event {
            EventLayer::Inner(User { message, .. }) => {
                let now = (self.clock)();
                if self.admit_hint(&message.subject, now) {
                    actions = actions.with_send(AsyncRequest::new(message));
                }
            }
            EventLayer::Owned(_outcome) => {
                if let Some(next) = self.in_flight.checked_sub(1) {
                    self.in_flight = next;
                }
            }
        }
        Ok(actions)
    }
}

/// Operation requesting one bounded refresh sweep across all known active directory subjects.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RefreshAllKnownSubjects;

impl OwnedItem for RefreshAllKnownSubjects {
    type Accepted = DirectoryRefreshResult;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

impl<Id: MeshIdentity + 'static> Service<RefreshAllKnownSubjects, StoreFault>
    for DirectorySyncWorker<Id>
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        worker: Self,
        _operation: RefreshAllKnownSubjects,
    ) -> Outcome<RefreshAllKnownSubjects, StoreFault> {
        Outcome::Completed(worker.refresh_all_known().await)
    }
}

/// Commands accepted by [`DirectoryRefreshActor`].
#[derive(Debug)]
pub enum DirectoryRefreshCommand {
    /// Trigger an immediate refresh sweep if one is not already running.
    RefreshNow(Reply<DirectoryRefreshResult>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RefreshActivity {
    Idle,
    Running,
}

type RefreshOutcome = Outcome<RefreshAllKnownSubjects, StoreFault>;
type RefreshEvent = EventLayer<RefreshOutcome, User<MailAddr, DirectoryRefreshCommand>>;
type RefreshSends = SendLayer<
    InterpreterRequests<AsyncRequest<RefreshAllKnownSubjects, StoreFault>>,
    InterpreterRequests<ReplyToCaller<DirectoryRefreshResult>>,
>;
type RefreshActions = Actions<MailAddr, Never, RefreshSends, NoBirths>;

/// Registered periodic directory refresher actor wrapped in [`StopOnShutdown`].
pub type PeriodicDirectoryRefresher = StopOnShutdown<Periodic<DirectoryRefreshActor>>;

/// Typed handle for triggering deterministic refreshes on [`PeriodicDirectoryRefresher`].
#[derive(Clone, Debug)]
pub struct DirectoryRefresherHandle {
    actor: ActorRef<PeriodicDirectoryRefresher>,
}

impl DirectoryRefresherHandle {
    /// Wrap a running [`PeriodicDirectoryRefresher`] reference.
    #[must_use]
    pub const fn new(actor: ActorRef<PeriodicDirectoryRefresher>) -> Self {
        Self { actor }
    }

    /// Trigger one immediate refresh sweep and return its summary once settled.
    ///
    /// # Errors
    /// Returns [`LocalCallError`] if the refresher actor has stopped.
    pub async fn refresh_now(&self) -> Result<DirectoryRefreshResult, LocalCallError> {
        ActorRef::local(&self.actor)
            .call(DirectoryRefreshCommand::RefreshNow)
            .await
    }
}

/// Pure-Bombay actor refreshing known directory entries on Bombay's [`Periodic`] timer
/// (`R2-H2`, zero `tokio::time::interval`).
#[derive(Debug)]
pub struct DirectoryRefreshActor {
    activity: RefreshActivity,
    last_summary: DirectoryRefreshResult,
    pending_replies: Vec<Reply<DirectoryRefreshResult>>,
}

impl Default for DirectoryRefreshActor {
    fn default() -> Self {
        Self {
            activity: RefreshActivity::Idle,
            last_summary: DirectoryRefreshResult::default(),
            pending_replies: Vec::new(),
        }
    }
}

impl DirectoryRefreshActor {
    /// Wrap this actor in Bombay's [`Periodic`] timer firing every `interval`.
    #[must_use]
    pub fn periodic(interval: Duration) -> Periodic<Self> {
        Periodic::new(Self::default(), interval, Self::on_tick)
    }

    fn start_refresh(&mut self) -> RefreshActions {
        if self.activity == RefreshActivity::Running {
            return Actions::cont();
        }
        self.activity = RefreshActivity::Running;
        Actions::cont().with_send(AsyncRequest::new(RefreshAllKnownSubjects))
    }

    fn on_tick(&mut self) -> RefreshActions {
        self.start_refresh()
    }

    fn reply_all(&mut self) -> RefreshActions {
        let mut actions = Actions::cont();
        for reply in self.pending_replies.drain(..) {
            actions = actions.with_send(reply.respond(self.last_summary));
        }
        actions
    }
}

impl BehaviorBase for DirectoryRefreshActor {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl Behavior for DirectoryRefreshActor {
    type Protocol = MessageProtocol<MailAddr, DirectoryRefreshCommand>;
    type Event = RefreshEvent;
    type Sends = RefreshSends;
    type Ph = Never;
    type Birth = NoBirths;
    type Error = Never;

    fn init(&mut self, _: InitializationTurn) -> BehaviorActed<Self> {
        Ok(Actions::cont())
    }

    fn transition(&mut self, _: ActiveTurn, event: Self::Event) -> BehaviorActed<Self> {
        Ok(match event {
            EventLayer::Inner(User { message, .. }) => match message {
                DirectoryRefreshCommand::RefreshNow(reply) => {
                    self.pending_replies.push(reply);
                    self.start_refresh()
                }
            },
            EventLayer::Owned(outcome) => {
                self.activity = RefreshActivity::Idle;
                if let Outcome::Completed(summary) = outcome {
                    self.last_summary = summary;
                }
                self.reply_all()
            }
        })
    }
}

/// Extract the [`ControllerAid`] entity ID from a Bombay family-isolated stream key
/// prefixed by `family_prefix`.
fn bada_controller_from_stream_key(bytes: &[u8], family_prefix: &[u8]) -> Option<ControllerAid> {
    let entity_id = bytes.strip_prefix(family_prefix)?;
    let id_text = std::str::from_utf8(entity_id).ok()?;
    ControllerAid::parse(id_text).ok()
}

/// Reconcile EVERY persisted [`BadaDirectoryEntity`] device withdrawal against
/// [`MeshDirectoryHandle`] at startup by scanning the raw event store (`read_all`) for all
/// streams in [`BADA_DIRECTORY_STREAM_FAMILY`] (union with `known_controllers`), failing
/// closed on any read or reconciliation error BEFORE any mesh actors are exposed.
///
/// # Errors
/// Returns [`StoreFault`] if scanning the event store, reading any persisted directory
/// aggregate, or reconciling a withdrawal fails.
pub async fn reconcile_bada_withdrawals_on_startup<Store>(
    raw_store: &Store,
    directories: &ReadOnlyEntities<BadaDirectoryEntity, Store, KelCborCodec>,
    directory_handle: &MeshDirectoryHandle,
    known_controllers: &[ControllerAid],
) -> Result<(), StoreFault>
where
    Store: PolicyInbox + RawEventStore + Send + Sync + 'static,
    Store::Error: std::error::Error + Send + Sync,
{
    let family = ProtocolName::try_from(Box::<str>::from(BADA_DIRECTORY_STREAM_FAMILY))
        .map_err(|err| StoreFault::new(NodeStorageFault::FamilyName(err)))?;
    let family_prefix =
        OutboxStreamAddressing::DedicatedFamily(family).stream_key_for_entity_id(b"");
    let mut controllers: BTreeSet<ControllerAid> = known_controllers.iter().cloned().collect();
    let stream = raw_store.read_all(None).await.map_err(StoreFault::new)?;
    let mut stream = pin!(stream);
    while let Some((_pos, stream_key, _envelope)) =
        stream.try_next().await.map_err(StoreFault::new)?
    {
        if let Some(controller) =
            bada_controller_from_stream_key(stream_key.as_bytes(), family_prefix.as_bytes())
        {
            controllers.insert(controller);
        }
    }

    for controller in controllers {
        let entity = directories.get(BadaDirectoryId::from(controller.clone()));
        let state = entity.state().await.map_err(StoreFault::new)?;
        for record in state.records() {
            if record.standing == DirectoryStanding::Withdrawn
                && let DirectoryGrant::Device(device) = &record.grant
            {
                let _outcome = directory_handle
                    .record_withdrawal(controller.clone(), device.clone())
                    .await?;
            }
        }
    }
    Ok(())
}
