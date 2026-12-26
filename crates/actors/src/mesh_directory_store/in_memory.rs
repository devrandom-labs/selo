//! The in-memory mesh directory backend: one actor owns the records, and the store asks it.

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Actions, BehaviorActed, InterpreterRequests};
use bombay::{Answer, CallReply, EndpointRef};
use selo_bombay::device_principal;
use selo_core::DeviceNodeAid;

use super::{
    KelPersistOutcome, LoadDirectoryState, LoadedDirectoryState, PendingDeviceTombstone,
    PersistedVerifiedKel, PutPendingTombstone, PutTerminalRevocation, PutVerifiedKel,
    TerminalDeviceRevocation,
};
use crate::in_memory_table::{TableVerdict, settle_on_table};
use crate::store_fault::StoreFault;

/// One node's directory, held in the memory of the actor that runs this table.
#[derive(Debug, Default)]
pub struct InMemoryMeshDirectoryTable {
    held: LoadedDirectoryState,
}

/// The withdrawal that the delegator `record` names would have left for its subject, or `None`
/// for a log that is not a delegated device's.
fn tombstone_settled_by(record: &PersistedVerifiedKel) -> Option<PendingDeviceTombstone> {
    let controller = record.delegator.clone()?;
    let device = DeviceNodeAid::parse(&record.subject.to_qb64()).ok()?;
    Some(PendingDeviceTombstone { controller, device })
}

impl InMemoryMeshDirectoryTable {
    /// A directory that holds nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn put_kel(&mut self, put: PutVerifiedKel) -> TableVerdict<PutVerifiedKel> {
        let PutVerifiedKel { record } = put;
        let settled = tombstone_settled_by(&record)
            .filter(|tombstone| self.held.pending_tombstones.contains(tombstone));
        let outcome = if let Some(PendingDeviceTombstone { controller, device }) = settled {
            self.revoke(TerminalDeviceRevocation { device, controller })?;
            KelPersistOutcome::StoredAndPromotedRevocation
        } else {
            KelPersistOutcome::Stored
        };
        self.held.kels.insert(record.subject.clone(), record);
        Ok(outcome)
    }

    /// Keep `revocation`, and drop the pending tombstone it settles.
    ///
    /// A device no mesh principal can name is refused, and nothing changes.
    fn revoke(&mut self, revocation: TerminalDeviceRevocation) -> Result<(), StoreFault> {
        let principal = device_principal(&revocation.device).map_err(StoreFault::new)?;
        self.held
            .pending_tombstones
            .remove(&PendingDeviceTombstone {
                controller: revocation.controller.clone(),
                device: revocation.device.clone(),
            });
        self.held.revoked_devices.insert(principal, revocation);
        Ok(())
    }

    /// Keep a pending tombstone, unless its controller's revocation of the device is already
    /// terminal.
    fn put_tombstone(&mut self, put: PutPendingTombstone) -> TableVerdict<PutPendingTombstone> {
        let PutPendingTombstone { tombstone } = put;
        let principal = device_principal(&tombstone.device).map_err(StoreFault::new)?;
        let settled = self
            .held
            .revoked_devices
            .get(&principal)
            .is_some_and(|revoked| revoked.controller == tombstone.controller);
        if !settled {
            self.held.pending_tombstones.insert(tombstone);
        }
        Ok(())
    }
}

/// One operation asked of an [`InMemoryMeshDirectoryTable`], and where its answer goes.
pub enum MeshDirectoryTableCall {
    /// Read everything the directory holds.
    Load {
        /// Where the answer goes.
        reply: CallReply<TableVerdict<LoadDirectoryState>>,
    },
    /// Keep a verified log.
    PutKel {
        /// The write asked for, boxed so that every call stays a small message.
        put: Box<PutVerifiedKel>,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<PutVerifiedKel>>,
    },
    /// Keep a terminal revocation.
    PutRevocation {
        /// The write asked for.
        put: Box<PutTerminalRevocation>,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<PutTerminalRevocation>>,
    },
    /// Keep a pending tombstone.
    PutTombstone {
        /// The write asked for.
        put: Box<PutPendingTombstone>,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<PutPendingTombstone>>,
    },
}

#[bombay::actor(sends = InterpreterRequests<Answer>)]
impl InMemoryMeshDirectoryTable {
    fn receive(&mut self, call: MeshDirectoryTableCall) -> BehaviorActed<Self> {
        let answer = match call {
            MeshDirectoryTableCall::Load { reply } => reply.respond(Ok(self.held.clone())),
            MeshDirectoryTableCall::PutKel { put, reply } => reply.respond(self.put_kel(*put)),
            MeshDirectoryTableCall::PutRevocation { put, reply } => {
                reply.respond(self.revoke(put.revocation))
            }
            MeshDirectoryTableCall::PutTombstone { put, reply } => {
                reply.respond(self.put_tombstone(*put))
            }
        };
        Ok(Actions::send(InterpreterRequests::one(answer)))
    }
}

/// The directory store whose records live in one actor's memory.
///
/// It keeps nothing across a restart: it is the reference the durable backends are held to.
#[derive(Clone, Debug)]
pub struct InMemoryMeshDirectoryStore {
    table: EndpointRef<InMemoryMeshDirectoryTable>,
}

impl InMemoryMeshDirectoryStore {
    /// The store over the records the actor behind `table` owns.
    #[must_use]
    pub const fn new(table: EndpointRef<InMemoryMeshDirectoryTable>) -> Self {
        Self { table }
    }
}

impl Service<LoadDirectoryState, StoreFault> for InMemoryMeshDirectoryStore {
    type Runner = EndpointRef<InMemoryMeshDirectoryTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: LoadDirectoryState,
    ) -> Outcome<LoadDirectoryState, StoreFault> {
        settle_on_table(table, operation, |LoadDirectoryState, reply| {
            MeshDirectoryTableCall::Load { reply }
        })
        .await
    }
}

impl Service<PutVerifiedKel, StoreFault> for InMemoryMeshDirectoryStore {
    type Runner = EndpointRef<InMemoryMeshDirectoryTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: PutVerifiedKel,
    ) -> Outcome<PutVerifiedKel, StoreFault> {
        settle_on_table(table, operation, |put, reply| {
            MeshDirectoryTableCall::PutKel {
                put: Box::new(put),
                reply,
            }
        })
        .await
    }
}

impl Service<PutTerminalRevocation, StoreFault> for InMemoryMeshDirectoryStore {
    type Runner = EndpointRef<InMemoryMeshDirectoryTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: PutTerminalRevocation,
    ) -> Outcome<PutTerminalRevocation, StoreFault> {
        settle_on_table(table, operation, |put, reply| {
            MeshDirectoryTableCall::PutRevocation {
                put: Box::new(put),
                reply,
            }
        })
        .await
    }
}

impl Service<PutPendingTombstone, StoreFault> for InMemoryMeshDirectoryStore {
    type Runner = EndpointRef<InMemoryMeshDirectoryTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: PutPendingTombstone,
    ) -> Outcome<PutPendingTombstone, StoreFault> {
        settle_on_table(table, operation, |put, reply| {
            MeshDirectoryTableCall::PutTombstone {
                put: Box::new(put),
                reply,
            }
        })
        .await
    }
}
