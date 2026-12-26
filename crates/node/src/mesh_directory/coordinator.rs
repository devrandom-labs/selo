//! Single-writer [`MeshDirectoryActor`], its durable [`MeshDirectoryWriter`] service, and
//! typed [`MeshDirectoryHandle`] (`H7`, `R2-H3`, `R2-M1`, `R4-H1`).

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use bombay::actors::external::{AsyncRequest, Outcome, Service};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, OwnedItem, SendLayer, User,
};
use bombay::prelude::{ActorRef, MailAddr, StopOnShutdown};
use bombay::remote::{MeshControl, MeshIdentity, RevocationFloorState};
use bombay::{Reply, ReplyToCaller};
use selo_actors::{
    KelHistoryDecision, MeshDirectoryStore, PutPendingTombstone, PutTerminalRevocation,
    PutVerifiedKel, ResolvedControllerState, ResolvedWitnessKel, StoreFault, WitnessPoolClient,
    reconcile_kel_history,
};
use selo_bombay::device_principal;
use selo_core::{ControllerAid, DeviceNodeAid};
use tokio::sync::watch;

use super::records::{
    FjallMeshDirectoryStore, KelPersistOutcome, PendingDeviceTombstone, PersistedVerifiedKel,
    TerminalDeviceRevocation,
};
use super::{MeshDirectorySnapshot, resolved_subject, unix_authority_now};

/// Commit quorum-verified KEL layers `[root, ..., subject]` into [`MeshDirectoryActor`].
#[derive(Clone, Debug)]
pub struct CommitVerifiedLayers {
    /// Ordered quorum-verified layers resolved from the witness pool (`Item #5`).
    pub layers: Vec<ResolvedWitnessKel>,
}

/// Outcome returned when [`MeshDirectoryActor`] processes a device withdrawal (`R2-H3`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectoryWithdrawalOutcome {
    /// Device's verified delegator matched `controller`; terminal revocation persisted & evicted.
    RevokedAndEvicted,
    /// Device KEL is not yet known; scoped pending tombstone `(controller, device)` persisted.
    StoredPendingTombstone,
    /// Device's verified delegator belongs to a different controller; cross-controller cut ignored.
    IgnoredDifferentDelegator,
}

/// Commands handled exclusively by the single-writer [`MeshDirectoryActor`].
#[derive(Debug)]
pub enum MeshDirectoryCommand {
    /// Reconcile and persist one ordered chain of quorum-verified KEL layers (`R4-H1`).
    CommitLayers {
        /// Verified layers `[root, ..., subject]`.
        layers: Vec<ResolvedWitnessKel>,
        /// Reply with the committed result.
        reply: Reply<Result<DirectoryWriteResult, StoreFault>>,
    },
    /// Enforce a root-signed `/end/role/cut` for `device` by `controller` (`R2-H3`, `R2-M1`).
    RecordWithdrawal {
        /// Controller that signed the cut reply.
        controller: ControllerAid,
        /// Target device AID named in the cut reply.
        device: DeviceNodeAid,
        /// Reply once durable persistence (and eviction, if applicable) completes.
        reply: Reply<Result<DirectoryWriteResult, StoreFault>>,
    },
}

/// Single-writer asynchronous work item executed by [`MeshDirectoryWriter`].
#[derive(Clone, Debug)]
pub enum DirectoryWriteOp {
    /// Persist reconciled layers and publish updated [`MeshDirectorySnapshot`].
    CommitLayers {
        /// Verified layers `[root, ..., subject]`.
        layers: Vec<ResolvedWitnessKel>,
    },
    /// Verify delegator ownership, persist terminal revocation or pending tombstone, and evict.
    RecordWithdrawal {
        /// Controller that published the `/end/role/cut`.
        controller: ControllerAid,
        /// Device named in the cut reply.
        device: DeviceNodeAid,
    },
}

/// Settled result of one [`DirectoryWriteOp`].
#[derive(Clone, Debug)]
pub enum DirectoryWriteResult {
    /// Reconciled controller key state and tail status for the leaf layer.
    Committed(Box<ResolvedControllerState>),
    /// Outcome of recording a device withdrawal.
    Withdrawn(DirectoryWithdrawalOutcome),
}

impl OwnedItem for DirectoryWriteOp {
    type Accepted = DirectoryWriteResult;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Single-writer `Service` mutating a [`MeshDirectoryStore`] (by default
/// [`FjallMeshDirectoryStore`]), updating the `watch::Sender<Arc<MeshDirectorySnapshot>>`, and
/// invoking [`MeshControl::evict_principal`] strictly on verified terminal revocations (`H2`,
/// `R2-H3`, `R2-M1`, `R4-H1`).
pub struct MeshDirectoryWriter<Id: MeshIdentity + 'static, Dir = FjallMeshDirectoryStore> {
    store: Dir,
    snapshot_tx: watch::Sender<Arc<MeshDirectorySnapshot>>,
    witness_pool: WitnessPoolClient<Id>,
    mesh_control: MeshControl<Id>,
}

impl<Id: MeshIdentity + 'static, Dir: Clone> Clone for MeshDirectoryWriter<Id, Dir> {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            snapshot_tx: self.snapshot_tx.clone(),
            witness_pool: self.witness_pool.clone(),
            mesh_control: self.mesh_control.clone(),
        }
    }
}

impl<Id, Dir> MeshDirectoryWriter<Id, Dir>
where
    Id: MeshIdentity + 'static,
    Dir: MeshDirectoryStore + Clone,
{
    /// Construct a single-writer directory service.
    #[must_use]
    pub const fn new(
        store: Dir,
        snapshot_tx: watch::Sender<Arc<MeshDirectorySnapshot>>,
        witness_pool: WitnessPoolClient<Id>,
        mesh_control: MeshControl<Id>,
    ) -> Self {
        Self {
            store,
            snapshot_tx,
            witness_pool,
            mesh_control,
        }
    }

    async fn apply_layers(
        &self,
        layers: &[ResolvedWitnessKel],
    ) -> Result<ResolvedControllerState, StoreFault> {
        let mut next_snapshot = (*self.snapshot_tx.borrow()).as_ref().clone();
        let now = unix_authority_now();
        let mut last_state: Option<ResolvedControllerState> = None;
        let mut parent_kel = None;
        let mut evict_promoted: Vec<DeviceNodeAid> = Vec::new();

        for layer in layers {
            let Some(subject) = resolved_subject(layer) else {
                return Err(StoreFault::new(io::Error::other(
                    "resolved layer has non-transferable subject",
                )));
            };
            let existing_history = next_snapshot
                .entries_by_controller
                .get(&subject)
                .map(|entry| entry.persisted.history());
            let decision =
                reconcile_kel_history(existing_history.as_ref(), layer, parent_kel.as_ref());

            match decision {
                KelHistoryDecision::Accept | KelHistoryDecision::AcceptSupersedingRecovery => {
                    let persisted =
                        PersistedVerifiedKel::from_resolved(layer).map_err(StoreFault::new)?;
                    let outcome = settled(
                        &self.store,
                        PutVerifiedKel {
                            record: persisted.clone(),
                        },
                    )
                    .await?;
                    if outcome == KelPersistOutcome::StoredAndPromotedRevocation
                        && let Some(delegator) = &persisted.delegator
                        && let Ok(device) = DeviceNodeAid::parse(&subject.to_qb64())
                    {
                        let rev = TerminalDeviceRevocation {
                            device: device.clone(),
                            controller: delegator.clone(),
                        };
                        if let Ok(principal) = device_principal(&device) {
                            next_snapshot.revoked_devices.insert(principal, rev);
                        }
                        next_snapshot
                            .pending_tombstones
                            .remove(&PendingDeviceTombstone {
                                controller: delegator.clone(),
                                device: device.clone(),
                            });
                        evict_promoted.push(device);
                    }
                    next_snapshot.insert_entry(persisted, Some(now), layer.tail_status);
                    last_state = Some(ResolvedControllerState {
                        snapshot: layer.verified.last_establishment_snapshot().clone(),
                        tail_status: layer.tail_status,
                    });
                    parent_kel = Some(layer.verified.clone());
                }
                KelHistoryDecision::KeepPersisted { tail_status } => {
                    next_snapshot.mark_confirmed(&subject, now, tail_status);
                    // F6: Reconstruct the full persisted `VerifiedKel` and propagate IT as
                    // `parent_kel` for delegated child layers (never the lagging witness view).
                    let kept_kel = reconstruct_persisted_kel(
                        next_snapshot.entries_by_controller.get(&subject),
                        parent_kel.as_ref(),
                    )?;
                    last_state = Some(ResolvedControllerState {
                        snapshot: kept_kel.last_establishment_snapshot().clone(),
                        tail_status,
                    });
                    parent_kel = Some(kept_kel);
                }
                KelHistoryDecision::Conflict => {
                    return Err(StoreFault::new(io::Error::other(
                        "resolved KEL diverges from persisted history without valid superseding recovery",
                    )));
                }
            }
        }

        let _ = self.snapshot_tx.send(Arc::new(next_snapshot.clone()));
        let mut latest_floor_state = next_snapshot.revocation_floor_state;
        for device in evict_promoted {
            if let Ok(principal) = device_principal(&device) {
                let report = self
                    .mesh_control
                    .evict_principal_permanently(principal)
                    .await;
                if matches!(report.floor_state, RevocationFloorState::Saturated { .. }) {
                    latest_floor_state = report.floor_state;
                }
            }
        }
        if latest_floor_state != next_snapshot.revocation_floor_state {
            next_snapshot.revocation_floor_state = latest_floor_state;
            let _ = self.snapshot_tx.send(Arc::new(next_snapshot));
        }
        last_state.ok_or_else(|| StoreFault::new(io::Error::other("empty resolved KEL layers")))
    }

    async fn apply_withdrawal(
        &self,
        controller: ControllerAid,
        device: DeviceNodeAid,
    ) -> Result<DirectoryWithdrawalOutcome, StoreFault> {
        let device_as_controller = ControllerAid::parse(&device.to_qb64())
            .map_err(|err| StoreFault::new(io::Error::other(err.to_string())))?;

        // Check known delegator first; if unknown, try resolving from witness pool!
        let mut known_delegator = {
            let current = Arc::clone(&self.snapshot_tx.borrow());
            current
                .entries_by_controller
                .get(&device_as_controller)
                .map(|entry| entry.persisted.delegator.clone())
        };

        if known_delegator.is_none() {
            let seeds = {
                let current = Arc::clone(&self.snapshot_tx.borrow());
                current.seeded_receipts_for(&device_as_controller)
            };
            if let Ok(layers) = self
                .witness_pool
                .resolve_all_layers_with_seeds(&device_as_controller, &seeds)
                .await
            {
                let _committed = self.apply_layers(&layers).await?;
                let current = Arc::clone(&self.snapshot_tx.borrow());
                known_delegator = current
                    .entries_by_controller
                    .get(&device_as_controller)
                    .map(|entry| entry.persisted.delegator.clone());
            }
        }

        match known_delegator {
            Some(Some(delegator)) if delegator == controller => {
                let revocation = TerminalDeviceRevocation {
                    device: device.clone(),
                    controller: controller.clone(),
                };
                settled(
                    &self.store,
                    PutTerminalRevocation {
                        revocation: revocation.clone(),
                    },
                )
                .await?;

                let mut next_snapshot = (*self.snapshot_tx.borrow()).as_ref().clone();
                if let Ok(principal) = device_principal(&device) {
                    next_snapshot
                        .revoked_devices
                        .insert(principal.clone(), revocation);
                    next_snapshot
                        .pending_tombstones
                        .remove(&PendingDeviceTombstone { controller, device });
                    let _ = self.snapshot_tx.send(Arc::new(next_snapshot.clone()));
                    let report = self
                        .mesh_control
                        .evict_principal_permanently(principal)
                        .await;
                    if matches!(report.floor_state, RevocationFloorState::Saturated { .. })
                        && report.floor_state != next_snapshot.revocation_floor_state
                    {
                        next_snapshot.revocation_floor_state = report.floor_state;
                        let _ = self.snapshot_tx.send(Arc::new(next_snapshot));
                    }
                }
                Ok(DirectoryWithdrawalOutcome::RevokedAndEvicted)
            }
            Some(_) => {
                // R2-H3: Cross-controller cut! Delegator is either None (Root) or another controller.
                Ok(DirectoryWithdrawalOutcome::IgnoredDifferentDelegator)
            }
            None => {
                // R2-H3: Device KEL not yet observed; persist scoped pending tombstone ONLY.
                let tombstone = PendingDeviceTombstone { controller, device };
                settled(
                    &self.store,
                    PutPendingTombstone {
                        tombstone: tombstone.clone(),
                    },
                )
                .await?;
                let mut next_snapshot = (*self.snapshot_tx.borrow()).as_ref().clone();
                next_snapshot.pending_tombstones.insert(tombstone);
                let _ = self.snapshot_tx.send(Arc::new(next_snapshot));
                Ok(DirectoryWithdrawalOutcome::StoredPendingTombstone)
            }
        }
    }
}

/// Ask `store` to run `operation`, treating a refused or uncertain write as a fault: every
/// directory write is idempotent, so the caller's retry repeats it safely.
async fn settled<Dir, Operation>(
    store: &Dir,
    operation: Operation,
) -> Result<Operation::Accepted, StoreFault>
where
    Dir: Service<Operation, StoreFault> + Clone,
    Operation: OwnedItem<Rejection = StoreFault>,
{
    let mut store = store.clone();
    match Dir::run(store.prepare(), operation).await {
        Outcome::Completed(accepted) => Ok(accepted),
        Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => Err(reason),
    }
}

fn reconstruct_persisted_kel(
    entry: Option<&super::LiveDirectoryEntry>,
    delegator_kel: Option<&selo_verify::VerifiedKel>,
) -> Result<selo_verify::VerifiedKel, StoreFault> {
    let entry = entry.ok_or_else(|| {
        StoreFault::new(io::Error::other(
            "persisted KEL entry missing during KeepPersisted reconciliation",
        ))
    })?;
    let mut raw = Vec::new();
    for frame in &entry.persisted.frames {
        raw.extend_from_slice(frame.as_bytes());
    }
    let policy = selo_verify::VerificationPolicy::standard().max_stream_frames(
        selo_verify::DEFAULT_MAX_STREAM_FRAMES.max(entry.persisted.frames.len()),
    );
    let kel_verifier = selo_verify::Verifier::new(policy);
    match delegator_kel {
        Some(parent) => kel_verifier.verify_delegated_kel_stream(&raw, parent),
        None => kel_verifier.verify_kel_stream(&raw),
    }
    .map_err(StoreFault::new)
}

impl<Id, Dir> Service<DirectoryWriteOp, StoreFault> for MeshDirectoryWriter<Id, Dir>
where
    Id: MeshIdentity + 'static,
    Dir: MeshDirectoryStore + Clone + Send + Sync + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        writer: Self,
        operation: DirectoryWriteOp,
    ) -> Outcome<DirectoryWriteOp, StoreFault> {
        let result = match &operation {
            DirectoryWriteOp::CommitLayers { layers } => writer
                .apply_layers(layers)
                .await
                .map(|state| DirectoryWriteResult::Committed(Box::new(state))),
            DirectoryWriteOp::RecordWithdrawal { controller, device } => writer
                .apply_withdrawal(controller.clone(), device.clone())
                .await
                .map(DirectoryWriteResult::Withdrawn),
        };
        match result {
            Ok(done) => Outcome::Completed(done),
            Err(reason) => Outcome::Rejected { operation, reason },
        }
    }
}

type DirectoryOutcome = Outcome<DirectoryWriteOp, StoreFault>;
type DirectoryEvent = EventLayer<DirectoryOutcome, User<MailAddr, MeshDirectoryCommand>>;
type DirectorySends = SendLayer<
    InterpreterRequests<AsyncRequest<DirectoryWriteOp, StoreFault>>,
    InterpreterRequests<ReplyToCaller<Result<DirectoryWriteResult, StoreFault>>>,
>;

/// Pure-Bombay single-writer actor serializing all [`FjallMeshDirectoryStore`] writes and
/// [`MeshDirectorySnapshot`] publications (`H7`, `R2-H3`, `R2-M1`, `R4-H1`).
#[derive(Default)]
pub struct MeshDirectoryActor {
    in_flight: Option<Reply<Result<DirectoryWriteResult, StoreFault>>>,
    queued: VecDeque<MeshDirectoryCommand>,
}

type DirectoryActions = Actions<MailAddr, Never, DirectorySends, NoBirths>;

impl MeshDirectoryActor {
    fn dispatch_next(&mut self, mut actions: DirectoryActions) -> DirectoryActions {
        if self.in_flight.is_some() {
            return actions;
        }
        let Some(command) = self.queued.pop_front() else {
            return actions;
        };
        match command {
            MeshDirectoryCommand::CommitLayers { layers, reply } => {
                self.in_flight = Some(reply);
                actions =
                    actions.with_send(AsyncRequest::new(DirectoryWriteOp::CommitLayers { layers }));
            }
            MeshDirectoryCommand::RecordWithdrawal {
                controller,
                device,
                reply,
            } => {
                self.in_flight = Some(reply);
                actions =
                    actions.with_send(AsyncRequest::new(DirectoryWriteOp::RecordWithdrawal {
                        controller,
                        device,
                    }));
            }
        }
        actions
    }
}

impl BehaviorBase for MeshDirectoryActor {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl Behavior for MeshDirectoryActor {
    type Protocol = MessageProtocol<MailAddr, MeshDirectoryCommand>;
    type Event = DirectoryEvent;
    type Sends = DirectorySends;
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
                self.queued.push_back(message);
                actions = self.dispatch_next(actions);
            }
            EventLayer::Owned(outcome) => {
                if let Some(reply) = self.in_flight.take() {
                    let answer = match outcome {
                        Outcome::Completed(result) => Ok(result),
                        Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => {
                            Err(reason)
                        }
                    };
                    actions = actions.with_send(reply.respond(answer));
                }
                actions = self.dispatch_next(actions);
            }
        }
        Ok(actions)
    }
}

/// Typed handle to the running single-writer [`MeshDirectoryActor`].
#[derive(Clone, Debug)]
pub struct MeshDirectoryHandle {
    actor: ActorRef<StopOnShutdown<MeshDirectoryActor>>,
}

impl MeshDirectoryHandle {
    /// Wrap a running [`MeshDirectoryActor`] reference.
    #[must_use]
    pub const fn new(actor: ActorRef<StopOnShutdown<MeshDirectoryActor>>) -> Self {
        Self { actor }
    }

    /// Reconcile and persist quorum-verified KEL layers `[root, ..., subject]`.
    ///
    /// # Errors
    /// Returns [`StoreFault`] if actor communication or durable persistence fails.
    pub async fn commit_layers(
        &self,
        layers: Vec<ResolvedWitnessKel>,
    ) -> Result<ResolvedControllerState, StoreFault> {
        let answer = ActorRef::local(&self.actor)
            .call(move |reply| MeshDirectoryCommand::CommitLayers { layers, reply })
            .await
            .map_err(StoreFault::new)??;
        match answer {
            DirectoryWriteResult::Committed(state) => Ok(*state),
            DirectoryWriteResult::Withdrawn(_) => Err(StoreFault::new(io::Error::other(
                "mismatched directory commit result",
            ))),
        }
    }

    /// Persist and enforce a root-signed device withdrawal (`R2-H3`, `R2-M1`).
    ///
    /// # Errors
    /// Returns [`StoreFault`] if actor communication or durable persistence fails.
    pub async fn record_withdrawal(
        &self,
        controller: ControllerAid,
        device: DeviceNodeAid,
    ) -> Result<DirectoryWithdrawalOutcome, StoreFault> {
        let answer = ActorRef::local(&self.actor)
            .call(move |reply| MeshDirectoryCommand::RecordWithdrawal {
                controller,
                device,
                reply,
            })
            .await
            .map_err(StoreFault::new)??;
        match answer {
            DirectoryWriteResult::Withdrawn(outcome) => Ok(outcome),
            DirectoryWriteResult::Committed(_) => Err(StoreFault::new(io::Error::other(
                "mismatched directory withdrawal result",
            ))),
        }
    }
}
