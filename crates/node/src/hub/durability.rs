//! The durable storage a single hub runs over, so that one application graph serves the
//! Fjall and the PostgreSQL hub alike.

use std::future::Future;

use bombay::durable::StoreConfig;
use bombay::ports::identity::{ConcreteSegmentError, IdentityNameError};
use bombay::prelude::{ShutdownError, StartupError};
use mnesis::Version;
use mnesis_store::inbox::PolicyInbox;
use mnesis_store::{RawEventStore, SnapshotStore, Store, StreamLister, WakeSource};
use selo_actors::{
    EscrowLimits, EscrowStore, EvictExpiredExternalReplays, KelCborCodec, MailboxQuotaPolicy,
    MeshDirectoryStore, OAuthGrantLimits, OAuthGrantStore, ReceiptStore, RelayQueue, StoreFault,
};

use bombay::actors::external::Service;
use mnesis_fjall::FjallStore;

use super::{HubShutdownError, HubStartupError, combine_shutdown_results};
use crate::fjall_escrow::FjallEscrowStore;
use crate::fjall_oauth_grants::FjallOAuthGrantStore;
use crate::fjall_receipts::FjallReceiptStore;
use crate::fjall_relay::FjallRelayQueue;
use crate::mesh_directory::FjallMeshDirectoryStore;
use crate::side_tables::SideTables;
use crate::storage::{NodeDurability, NodeStorageFault};

pub(crate) mod sealed {
    /// Only the storages this crate opens can hold a hub.
    pub trait Sealed {}
}

/// An opened event store and the side tables beside it, as a single hub uses them.
pub trait HubDurability: sealed::Sealed + Send + Sync + 'static {
    /// The event store hosting every aggregate.
    type Events: PolicyInbox
        + StreamLister<Error: std::error::Error + Send + Sync>
        + WakeSource<Error: Send + Sync + 'static>
        + RawEventStore<AllStream: Unpin>
        + SnapshotStore<Vec<u8>, Version>
        + Send
        + Sync
        + 'static;
    /// The tables beside the event store.
    type SideTables;
    /// The witness's receipts.
    type Receipts: ReceiptStore + Clone + Sync + 'static;
    /// The witness's parked events.
    type Escrow: EscrowStore + Clone + Sync + 'static;
    /// The relay's mailboxes.
    type Relay: RelayQueue
        + Service<EvictExpiredExternalReplays, StoreFault>
        + Clone
        + Sync
        + 'static;
    /// The gateways' OAuth grant records.
    type Grants: OAuthGrantStore + Clone + Sync + 'static;
    /// The node's verified mesh key directory and terminal device revocations.
    type MeshDirectory: MeshDirectoryStore + Clone + Sync + 'static;
    /// Why a hub over this storage did not stop cleanly.
    type ShutdownFault;

    /// The raw event store backend, for startup stream enumeration.
    fn events(&self) -> &Self::Events;
    /// The tables beside the event store.
    fn side_tables(&self) -> &Self::SideTables;
    /// How an application hosts its aggregates in the event store.
    fn store_config(&self) -> StoreConfig<Self::Events, KelCborCodec>;
    /// The event store itself, for direct range reads.
    fn event_store(&self) -> Store<Self::Events>;
    /// The witness's receipts.
    fn receipts(&self) -> Self::Receipts;
    /// The witness's parked events, bounded by `limits`.
    fn escrow(&self, limits: EscrowLimits) -> Self::Escrow;
    /// The relay's mailboxes, each holding what `policy` allows.
    fn relay(&self, policy: MailboxQuotaPolicy) -> Self::Relay;
    /// The gateways' OAuth grant records, bounded by `limits`.
    fn oauth_grants(&self, limits: OAuthGrantLimits) -> Self::Grants;
    /// The node's verified mesh key directory and terminal device revocations.
    fn mesh_directory(&self) -> Self::MeshDirectory;
    /// Close the storage once the application over it has stopped as `stopped` says.
    fn close_after(
        self,
        stopped: Result<(), ShutdownError>,
    ) -> impl Future<Output = Result<(), Self::ShutdownFault>> + Send;
    /// Close the storage of a hub that did not start.
    fn abandon(self) -> impl Future<Output = ()> + Send;
}

impl sealed::Sealed for NodeDurability {}

impl HubDurability for NodeDurability {
    type Events = FjallStore;
    type SideTables = SideTables;
    type Receipts = FjallReceiptStore;
    type Escrow = FjallEscrowStore;
    type Relay = FjallRelayQueue;
    type Grants = FjallOAuthGrantStore;
    type MeshDirectory = FjallMeshDirectoryStore;
    type ShutdownFault = HubShutdownError;

    fn events(&self) -> &FjallStore {
        self.events()
    }

    fn side_tables(&self) -> &SideTables {
        self.side_tables()
    }

    fn store_config(&self) -> StoreConfig<FjallStore, KelCborCodec> {
        self.store_config()
    }

    fn event_store(&self) -> Store<FjallStore> {
        self.event_store()
    }

    fn receipts(&self) -> FjallReceiptStore {
        self.side_tables().receipts()
    }

    fn escrow(&self, limits: EscrowLimits) -> FjallEscrowStore {
        self.side_tables().escrow(limits)
    }

    fn relay(&self, policy: MailboxQuotaPolicy) -> FjallRelayQueue {
        self.side_tables().relay(policy)
    }

    fn oauth_grants(&self, limits: OAuthGrantLimits) -> FjallOAuthGrantStore {
        self.side_tables().oauth_grants(limits)
    }

    fn mesh_directory(&self) -> FjallMeshDirectoryStore {
        self.side_tables().mesh_directory()
    }

    async fn close_after(self, stopped: Result<(), ShutdownError>) -> Result<(), HubShutdownError> {
        combine_shutdown_results(stopped, self.close().await)
    }

    async fn abandon(self) {
        if let Err(fault) = self.close().await {
            tracing::warn!(%fault, "the store of a hub that did not start was not closed");
        }
    }
}

/// Why the application of a single hub did not start, whatever storage it is over.
#[derive(Debug, thiserror::Error)]
pub(crate) enum HubGraphFault {
    /// An aggregate's stream family was refused.
    #[error("aggregate stream family configuration failed: {0}")]
    Family(#[from] NodeStorageFault),
    /// The application did not start, or did not join the mesh.
    #[error("Bombay application startup failed: {0}")]
    App(#[from] StartupError),
    /// A topic name was refused.
    #[error("invalid Selo topic name: {0}")]
    TopicName(#[from] ConcreteSegmentError),
    /// The name of a topic publisher actor was refused.
    #[error("invalid topic publisher actor name: {0:?}")]
    ActorName(IdentityNameError),
    /// Startup reconciliation failed fail-closed before exposing the mesh.
    #[error("startup reconciliation failed before exposing mesh: {0}")]
    Reconciliation(#[source] StoreFault),
}

impl From<HubGraphFault> for HubStartupError {
    fn from(fault: HubGraphFault) -> Self {
        match fault {
            HubGraphFault::Family(source) => Self::Storage(source),
            HubGraphFault::App(source) => Self::App(source),
            HubGraphFault::TopicName(source) => Self::TopicName(source),
            HubGraphFault::ActorName(refused) => Self::ActorName(refused),
            HubGraphFault::Reconciliation(source) => Self::Reconciliation(source),
        }
    }
}
