//! Rebuild an authenticated KEL root from the committed event stream.

use futures::TryStreamExt;
use mnesis::{AggregateRoot, KernelError, Version};
use mnesis_store::RawEventStore;
use selo_naming::Aid;

use crate::transaction::kel_stream;
use crate::{KelAggregate, KelError, KelState};

/// A store read, corrupted fact or revalidation failure during rehydration.
#[derive(Debug, thiserror::Error)]
pub enum LoadKelError<E: std::error::Error + Send + Sync + 'static> {
    /// Accepted-stream read failed.
    #[error("KEL stream read failed: {0}")]
    Store(#[source] E),
    /// A non-KEL event was stored in the accepted KEL stream.
    #[error("accepted KEL stream contains another event type")]
    WrongEventType,
    /// This loader has no upcaster for a later accepted-fact envelope schema.
    #[error("unsupported accepted KEL fact schema version {0}")]
    UnsupportedSchemaVersion(u32),
    /// Exact stored wire no longer verifies against the preceding accepted state.
    #[error(transparent)]
    Decision(#[from] KelError),
    /// Mnesis storage versions are not contiguous.
    #[error(transparent)]
    Kernel(#[from] KernelError),
    /// A non-empty decision produced no event fact.
    #[error("accepted KEL decision produced no event")]
    EmptyDecision,
    /// The trusted fold detected a corrupt accepted-fact sequence.
    #[error("accepted KEL stream rehydrated to corrupt state")]
    CorruptState,
}

/// Load one AID's accepted stream and revalidate each exact signed fact in
/// order before applying the trusted snapshot fold. Competing raw candidate
/// streams are retained separately and never silently replace this head.
///
/// # Errors
/// Returns the typed store, wire, KEL or storage-version failure.
pub async fn load_kel<S: RawEventStore>(
    store: &S,
    aid: Aid,
) -> Result<AggregateRoot<KelAggregate>, LoadKelError<S::Error>> {
    let key = kel_stream(&aid);
    let stream = store
        .read_stream(&key, Version::INITIAL)
        .await
        .map_err(LoadKelError::Store)?;
    futures::pin_mut!(stream);
    let mut root = AggregateRoot::<KelAggregate>::new(aid);
    while let Some(row) = stream.try_next().await.map_err(LoadKelError::Store)? {
        if row.event_type() != "selo.kel.accepted" {
            return Err(LoadKelError::WrongEventType);
        }
        if row.schema_version() != 1 {
            return Err(LoadKelError::UnsupportedSchemaVersion(row.schema_version()));
        }
        let decided = KelAggregate::decide(&root, row.payload().to_vec())?;
        let accepted = decided
            .into_iter()
            .next()
            .ok_or(LoadKelError::EmptyDecision)?;
        root.replay(row.version(), &accepted)?;
        if matches!(root.state(), KelState::Corrupt) {
            return Err(LoadKelError::CorruptState);
        }
    }
    Ok(root)
}
