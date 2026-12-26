//! Durable storage layout and Mnesis family configuration for `selo-node`.
//!
//! Opens the node's [`FjallStore`] with [`Durability::SyncAll`] and its
//! companion [`SideTables`] under one data directory, wires
//! [`StoreFaultEscalation::FailClosedShutdown`], and assigns each durable
//! aggregate its own Mnesis stream family so multi-role nodes never share a
//! stream namespace.

use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bombay::durable::{
    AggregateHosting, BackendSnapshots, ProtocolName, StoreConfig, StoreFaultEscalation,
};
use bombay::ports::identity::IdentityNameError;
use mnesis_fjall::{Durability, FjallError, FjallStore};
use mnesis_store::Store;
use selo_actors::{
    BadaDirectoryEntity, CredentialStatusEntity, DuplicityEntity, HandleEntity,
    IssuerTelQuotaEntity, KelCborCodec, KelEntity, TEL_CREDENTIAL_STREAM_FAMILY,
    TEL_QUOTA_STREAM_FAMILY, TEL_REGISTRY_STREAM_FAMILY, TelRegistryEntity,
};
use tokio::task::{JoinError, spawn_blocking};

use crate::side_tables::{SideTableFault, SideTables};

/// Stream family isolating [`KelEntity`] event logs on a shared store.
pub const KEL_STREAM_FAMILY: &str = "selo-kel";

/// Stream family isolating [`HandleEntity`] ownership streams on a shared store.
pub const HANDLE_STREAM_FAMILY: &str = "selo-handle";

/// Stream family isolating [`BadaDirectoryEntity`] streams on a shared store.
pub const BADA_DIRECTORY_STREAM_FAMILY: &str = "selo-bada-directory";

/// Stream family isolating [`DuplicityEntity`] evidence logs on a shared store.
pub const DUPLICITY_STREAM_FAMILY: &str = "selo-duplicity";

/// Default snapshot cadence (events between snapshots) for [`KelEntity`].
pub const DEFAULT_KEL_SNAPSHOT_CADENCE: NonZeroU64 = match NonZeroU64::new(64) {
    Some(cadence) => cadence,
    None => unreachable!(),
};

/// Default idle passivation duration for quiescent hosted aggregates.
pub const DEFAULT_IDLE_PASSIVATION: Duration = Duration::from_secs(300);

/// Directory layout under one `selo-node` data directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeStorageLayout {
    events_dir: PathBuf,
    side_tables_dir: PathBuf,
}

impl NodeStorageLayout {
    /// Place the event store and side tables beneath `root`.
    #[must_use]
    pub fn under(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref();
        Self {
            events_dir: root.join("events"),
            side_tables_dir: root.join("side-tables"),
        }
    }

    /// Directory holding the Mnesis [`FjallStore`] event log.
    #[must_use]
    pub fn events_dir(&self) -> &Path {
        &self.events_dir
    }

    /// Directory holding the companion [`SideTables`] database.
    #[must_use]
    pub fn side_tables_dir(&self) -> &Path {
        &self.side_tables_dir
    }
}

/// Failure opening or closing a node's durable storage.
#[derive(Debug, thiserror::Error)]
pub enum NodeStorageFault {
    /// Opening or closing the Mnesis Fjall event store failed.
    #[error("failed to open or close the Mnesis Fjall event store")]
    EventStore(#[from] Box<FjallError>),
    /// Opening the companion side tables failed.
    #[error("failed to open the companion side tables")]
    SideTables(#[from] SideTableFault),
    /// The blocking open task did not finish.
    #[error("the blocking storage task did not finish")]
    BlockingTask(#[from] JoinError),
    /// An aggregate family name was rejected by Bombay's protocol-name rules.
    #[error("invalid aggregate stream family name: {0:?}")]
    FamilyName(IdentityNameError),
}

/// Opened durable event store (`Durability::SyncAll`) and side tables of one node.
#[derive(Clone)]
pub struct NodeDurability {
    events: FjallStore,
    side_tables: SideTables,
}

impl NodeDurability {
    /// Open both durable stores beneath `root` with `Durability::SyncAll`.
    ///
    /// # Errors
    /// Returns [`NodeStorageFault`] if either Fjall database fails to open.
    pub async fn open(root: impl AsRef<Path>) -> Result<Self, NodeStorageFault> {
        Self::open_layout(&NodeStorageLayout::under(root)).await
    }

    /// Open both durable stores at `layout` with `Durability::SyncAll`.
    ///
    /// # Errors
    /// Returns [`NodeStorageFault`] if either Fjall database fails to open.
    pub async fn open_layout(layout: &NodeStorageLayout) -> Result<Self, NodeStorageFault> {
        let events_dir = layout.events_dir().to_path_buf();
        let events = spawn_blocking(move || {
            FjallStore::builder(&events_dir)
                .durability(Durability::SyncAll)
                .open()
                .map_err(Box::new)
        })
        .await??;
        let side_tables = SideTables::open(layout.side_tables_dir()).await?;
        Ok(Self {
            events,
            side_tables,
        })
    }

    /// Event store handle backed by Fjall (`Durability::SyncAll`).
    #[must_use]
    pub const fn events(&self) -> &FjallStore {
        &self.events
    }

    /// Companion side tables (receipts, escrow, relay mailboxes).
    #[must_use]
    pub const fn side_tables(&self) -> &SideTables {
        &self.side_tables
    }

    /// A typed event-store handle over the durable [`FjallStore`], for direct range reads.
    #[must_use]
    pub fn event_store(&self) -> Store<FjallStore> {
        Store::new(self.events.clone())
    }

    /// Build Bombay's [`StoreConfig`] with [`KelCborCodec`] and
    /// [`StoreFaultEscalation::FailClosedShutdown`].
    #[must_use]
    pub fn store_config(&self) -> StoreConfig<FjallStore, KelCborCodec> {
        StoreConfig::new(Store::new(self.events.clone()))
            .codec(KelCborCodec::default())
            .fault_escalation(StoreFaultEscalation::FailClosedShutdown)
    }

    /// Release side-table handles and drain + close the underlying [`FjallStore`].
    ///
    /// Call after [`bombay::RunningApp::shutdown`] completes so no hosted aggregate
    /// still retains a clone of the store handle.
    ///
    /// # Errors
    /// Returns [`NodeStorageFault::EventStore`] if another handle still retains
    /// the Fjall store or closing fails.
    pub async fn close(self) -> Result<(), NodeStorageFault> {
        let Self {
            events,
            side_tables,
        } = self;
        drop(side_tables);
        events.close().await.map_err(Box::new)?;
        Ok(())
    }
}

fn family_name(raw: &'static str) -> Result<ProtocolName, NodeStorageFault> {
    ProtocolName::try_from(Box::<str>::from(raw)).map_err(NodeStorageFault::FamilyName)
}

/// Family-isolated [`AggregateHosting`] for [`KelEntity`] with native Fjall snapshots.
///
/// # Errors
/// Returns [`NodeStorageFault::FamilyName`] if [`KEL_STREAM_FAMILY`] is invalid.
pub fn kel_hosting(
    snapshot_cadence: NonZeroU64,
    idle_passivate_after: Duration,
) -> Result<AggregateHosting<KelEntity, BackendSnapshots>, NodeStorageFault> {
    Ok(AggregateHosting::new(KelEntity)
        .family(family_name(KEL_STREAM_FAMILY)?)
        .snapshot_every(snapshot_cadence)
        .idle_passivate_after(idle_passivate_after))
}

/// Family-isolated [`AggregateHosting`] for [`HandleEntity`].
///
/// # Errors
/// Returns [`NodeStorageFault::FamilyName`] if [`HANDLE_STREAM_FAMILY`] is invalid.
pub fn handle_hosting(
    idle_passivate_after: Duration,
) -> Result<AggregateHosting<HandleEntity>, NodeStorageFault> {
    Ok(AggregateHosting::new(HandleEntity)
        .family(family_name(HANDLE_STREAM_FAMILY)?)
        .idle_passivate_after(idle_passivate_after))
}

/// Family-isolated [`AggregateHosting`] for [`BadaDirectoryEntity`].
///
/// # Errors
/// Returns [`NodeStorageFault::FamilyName`] if [`BADA_DIRECTORY_STREAM_FAMILY`] is invalid.
pub fn bada_directory_hosting(
    idle_passivate_after: Duration,
) -> Result<AggregateHosting<BadaDirectoryEntity>, NodeStorageFault> {
    Ok(AggregateHosting::new(BadaDirectoryEntity)
        .family(family_name(BADA_DIRECTORY_STREAM_FAMILY)?)
        .idle_passivate_after(idle_passivate_after))
}

/// Family-isolated [`AggregateHosting`] for [`DuplicityEntity`].
///
/// # Errors
/// Returns [`NodeStorageFault::FamilyName`] if [`DUPLICITY_STREAM_FAMILY`] is invalid.
pub fn duplicity_hosting(
    idle_passivate_after: Duration,
) -> Result<AggregateHosting<DuplicityEntity>, NodeStorageFault> {
    Ok(AggregateHosting::new(DuplicityEntity)
        .family(family_name(DUPLICITY_STREAM_FAMILY)?)
        .idle_passivate_after(idle_passivate_after))
}

/// Family-isolated [`AggregateHosting`] for [`IssuerTelQuotaEntity`].
///
/// # Errors
/// Returns [`NodeStorageFault::FamilyName`] if [`TEL_QUOTA_STREAM_FAMILY`] is invalid.
pub(crate) fn tel_quota_hosting(
    idle_passivate_after: Duration,
) -> Result<AggregateHosting<IssuerTelQuotaEntity>, NodeStorageFault> {
    Ok(AggregateHosting::new(IssuerTelQuotaEntity)
        .family(family_name(TEL_QUOTA_STREAM_FAMILY)?)
        .idle_passivate_after(idle_passivate_after))
}

/// Family-isolated [`AggregateHosting`] for [`CredentialStatusEntity`].
///
/// # Errors
/// Returns [`NodeStorageFault::FamilyName`] if [`TEL_CREDENTIAL_STREAM_FAMILY`] is invalid.
pub(crate) fn credential_status_hosting(
    idle_passivate_after: Duration,
) -> Result<AggregateHosting<CredentialStatusEntity>, NodeStorageFault> {
    Ok(AggregateHosting::new(CredentialStatusEntity)
        .family(family_name(TEL_CREDENTIAL_STREAM_FAMILY)?)
        .idle_passivate_after(idle_passivate_after))
}

/// Family-isolated [`AggregateHosting`] for [`TelRegistryEntity`].
///
/// # Errors
/// Returns [`NodeStorageFault::FamilyName`] if [`TEL_REGISTRY_STREAM_FAMILY`] is invalid.
pub(crate) fn tel_registry_hosting(
    idle_passivate_after: Duration,
) -> Result<AggregateHosting<TelRegistryEntity>, NodeStorageFault> {
    Ok(AggregateHosting::new(TelRegistryEntity)
        .family(family_name(TEL_REGISTRY_STREAM_FAMILY)?)
        .idle_passivate_after(idle_passivate_after))
}
