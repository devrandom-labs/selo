//! Rebuild an authenticated KEL root from the committed event stream.

use futures::TryStreamExt;
use mnesis::{AggregateRoot, KernelError, Version};
use mnesis_store::RawEventStore;
use mnesis_store::envelope::PersistedEnvelope;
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

/// Read-only inspection result for one accepted KEL stream. A rejected fact
/// remains in storage; this result never changes the stream or any effect.
pub enum KelReplayAudit<E: std::error::Error + Send + Sync + 'static> {
    /// Every accepted fact revalidated and folded.
    Accepted(AggregateRoot<KelAggregate>),
    /// The first fact that cannot be trusted under the current decision.
    Quarantined(RejectedKelFact<E>),
}

/// Exact persisted row and verified coordinate immediately before failure.
/// The preceding coordinate is saved before replay because a corrupt trusted
/// fold can consume a row while entering `KelState::Corrupt`.
pub struct RejectedKelFact<E: std::error::Error + Send + Sync + 'static> {
    /// Original persisted envelope, including version, schema and payload.
    pub row: PersistedEnvelope,
    /// Why this row could not enter the authenticated canonical history.
    pub reason: LoadKelError<E>,
    /// Last successfully replayed Mnesis version, if any.
    pub prior_storage_version: Option<Version>,
    /// Last successfully replayed KERI sequence, if any.
    pub prior_protocol_sn: Option<u128>,
    /// Last successfully replayed event SAID, if any.
    pub prior_said: Option<String>,
}

/// Inspect one accepted stream without mutating it, stopping at the first
/// unauthenticated, malformed, unsupported-schema or noncontiguous fact.
/// Store read errors remain errors; a readable but rejected fact is returned
/// with its exact envelope for an operator-controlled export/quarantine flow.
///
/// # Errors
/// Returns a store read failure; no partial result is claimed after one.
pub async fn audit_kel<S: RawEventStore>(
    store: &S,
    aid: Aid,
) -> Result<KelReplayAudit<S::Error>, LoadKelError<S::Error>> {
    Ok(audit_kel_with_match(store, aid, None).await?.0)
}

async fn audit_kel_with_match<S: RawEventStore>(
    store: &S,
    aid: Aid,
    expected: Option<(&[u8; 32], &str)>,
) -> Result<(KelReplayAudit<S::Error>, bool), LoadKelError<S::Error>> {
    let key = kel_stream(&aid);
    let stream = store
        .read_stream(&key, Version::INITIAL)
        .await
        .map_err(LoadKelError::Store)?;
    futures::pin_mut!(stream);
    let mut root = AggregateRoot::<KelAggregate>::new(aid);
    let mut matched = false;
    while let Some(row) = stream.try_next().await.map_err(LoadKelError::Store)? {
        let prior_storage_version = root.version();
        let (prior_protocol_sn, prior_said) = match root.state() {
            KelState::Live(history) => (
                Some(history.view().sn().value()),
                Some(history.view().latest_said().to_qb64()),
            ),
            KelState::Empty | KelState::Corrupt => (None, None),
        };
        let verdict: Result<(), LoadKelError<S::Error>> = (|| {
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
            if !matched && let Some((wire_digest, said)) = expected {
                matched = blake3::hash(accepted.wire()).as_bytes() == wire_digest
                    && accepted.event().said().to_qb64() == said;
            }
            Ok(())
        })();
        if let Err(reason) = verdict {
            return Ok((
                KelReplayAudit::Quarantined(RejectedKelFact {
                    row,
                    reason,
                    prior_storage_version,
                    prior_protocol_sn,
                    prior_said,
                }),
                matched,
            ));
        }
    }
    Ok((KelReplayAudit::Accepted(root), matched))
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
    match audit_kel(store, aid).await? {
        KelReplayAudit::Accepted(root) => Ok(root),
        KelReplayAudit::Quarantined(rejected) => Err(rejected.reason),
    }
}

/// Revalidate the complete accepted stream and find one exact command claim
/// in the same replay. The matching fact may have been displaced by a valid
/// recovery rotation, but it must remain among the immutable accepted facts.
pub(crate) async fn load_kel_matching<S: RawEventStore>(
    store: &S,
    aid: Aid,
    wire_digest: &[u8; 32],
    said: &str,
) -> Result<bool, LoadKelError<S::Error>> {
    let (audit, matched) = audit_kel_with_match(store, aid, Some((wire_digest, said))).await?;
    match audit {
        KelReplayAudit::Accepted(_) => Ok(matched),
        KelReplayAudit::Quarantined(rejected) => Err(rejected.reason),
    }
}
