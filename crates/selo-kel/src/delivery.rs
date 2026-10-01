//! Effect delivery from a committed intent with a durable receipt boundary.

use std::error::Error;
use std::future::Future;

use bytes::Bytes;
use futures::TryStreamExt;
use mnesis::Version;
use mnesis_store::envelope::{EnvelopeError, pending_envelope};
use mnesis_store::import::{AtomicAppend, AtomicAppendError, PlannedAppend};
use mnesis_store::{RawEventStore, StreamKey};
use selo_naming::{Aid, Said};

use crate::LoadKelError;
use crate::load::load_kel_matching;
use crate::transaction::{CommandId, command_stream, intent_stream};

/// The immutable acknowledgement stream for one outgoing command.
#[must_use]
pub fn receipt_stream(command: CommandId) -> StreamKey {
    let mut key = b"selo/receipt/".to_vec();
    key.extend_from_slice(command.as_bytes());
    StreamKey::from_bytes(key)
}

/// Factual effect delivery outcome. A receipt is durable only after append.
#[derive(Debug)]
pub enum DeliveryOutcome<P> {
    /// This call persisted a receipt for the external sink acknowledgement.
    Recorded(P),
    /// A receipt for this exact committed intent already existed.
    PreviouslyRecorded,
}

/// Distinct durable-read, sink and receipt-append failures.
#[derive(Debug, thiserror::Error)]
pub enum DeliveryError<StoreError, SinkError>
where
    StoreError: Error + Send + Sync + 'static,
    SinkError: Error + Send + Sync + 'static,
{
    /// No committed outgoing intent exists for this command.
    #[error("no committed outgoing intent for command")]
    MissingIntent,
    /// The outgoing intent envelope is not the selected versioned format.
    #[error("outgoing intent envelope is invalid")]
    InvalidIntent,
    /// An existing receipt has the wrong schema, intent hash or multiplicity.
    #[error("effect receipt does not bind the committed intent")]
    InvalidReceipt,
    /// A committed outbox has no matching accepted-command marker.
    #[error("outgoing intent has no accepted-command marker")]
    MissingMarker,
    /// The marker does not bind an exact valid AID, SAID and intent digest.
    #[error("outgoing intent has an invalid accepted-command marker")]
    InvalidMarker,
    /// The claimed exact accepted wire is absent from the revalidated KEL.
    #[error("accepted-command marker has no matching accepted KEL fact")]
    UnboundMarker,
    /// Revalidating the accepted KEL failed; no external effect was invoked.
    #[error("accepted KEL cannot authorize effect delivery: {0}")]
    UntrustedKel(#[source] LoadKelError<StoreError>),
    /// An external sink returned no acknowledgement payload.
    #[error("external sink acknowledgement is empty")]
    EmptyAcknowledgement,
    /// An external sink acknowledgement exceeded one mebibyte.
    #[error("external sink acknowledgement exceeds one mebibyte")]
    AcknowledgementTooLarge,
    /// The committed intent or receipt read failed.
    #[error("effect evidence read failed: {0}")]
    Read(#[source] StoreError),
    /// The external sink did not acknowledge delivery.
    #[error("external sink failed: {0}")]
    Sink(#[source] SinkError),
    /// Receipt envelope construction failed.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// Receipt append failed and no matching receipt was found.
    #[error("effect receipt append failed: {0}")]
    Append(#[source] AtomicAppendError<StoreError>),
    /// Receipt append may have committed; a later lookup must resolve it.
    #[error("effect receipt append remains ambiguous: {0}")]
    AmbiguousAppend(#[source] AtomicAppendError<StoreError>),
    /// Receipt append failed and its reconciliation read also failed.
    #[error("receipt append failed ({append}); reconciliation read failed ({read})")]
    Reconcile {
        /// Original append error.
        append: AtomicAppendError<StoreError>,
        /// Subsequent receipt read error.
        #[source]
        read: StoreError,
    },
}

/// Deliver one committed outgoing intent, then persist the sink's receipt.
/// The sink receives the stable command ID as its idempotency key and an owned
/// view of the exact committed payload. The outbox and its exact command
/// marker must bind to a KEL that still replays under the current validator.
/// A crash after sink acknowledgement but before receipt append can
/// invoke the sink again; the sink must deduplicate by command ID. A `$all`
/// consumer can call this function for each `selo.intent.pending` event and
/// checkpoint after this function returns a durable outcome.
///
/// # Errors
/// Returns typed store, malformed evidence, sink and ambiguous receipt errors.
pub async fn deliver_intent<S, F, Fut, SinkError>(
    store: &S,
    command: CommandId,
    sink: F,
) -> Result<DeliveryOutcome<S::AllPosition>, DeliveryError<S::Error, SinkError>>
where
    S: AtomicAppend,
    F: FnOnce(CommandId, Bytes) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, SinkError>>,
    SinkError: Error + Send + Sync + 'static,
{
    let intent = read_intent(store, command).await?;
    let digest = blake3::hash(&intent);
    let claim = read_marker(store, command, digest.as_bytes()).await?;
    let matched = load_kel_matching(store, claim.aid, &claim.wire_digest, claim.said.as_str())
        .await
        .map_err(DeliveryError::UntrustedKel)?;
    if !matched {
        return Err(DeliveryError::UnboundMarker);
    }
    if read_receipt(store, command, digest.as_bytes()).await? {
        return Ok(DeliveryOutcome::PreviouslyRecorded);
    }
    let acknowledgement = sink(command, intent).await.map_err(DeliveryError::Sink)?;
    if acknowledgement.is_empty() {
        return Err(DeliveryError::EmptyAcknowledgement);
    }
    if acknowledgement.len() > 1_048_576 {
        return Err(DeliveryError::AcknowledgementTooLarge);
    }
    let mut claim = Vec::with_capacity(32 + acknowledgement.len());
    claim.extend_from_slice(digest.as_bytes());
    claim.extend_from_slice(&acknowledgement);
    let write = PlannedAppend {
        target: receipt_stream(command),
        expected_version: None,
        head: pending_envelope(Version::INITIAL)
            .event_type("selo.intent.delivered")
            .payload(Bytes::from(claim))
            .build()?,
        tail: Vec::new(),
    };
    match store.atomic_append_many(&[write]).await {
        Ok(Some(position)) => Ok(DeliveryOutcome::Recorded(position)),
        Ok(None) => unreachable!("one planned receipt append cannot be empty"),
        Err(append) => {
            let recorded = match read_receipt(store, command, digest.as_bytes()).await {
                Ok(recorded) => recorded,
                Err(DeliveryError::Read(read)) => {
                    return Err(DeliveryError::Reconcile { append, read });
                }
                Err(other) => return Err(other),
            };
            if recorded {
                Ok(DeliveryOutcome::PreviouslyRecorded)
            } else if matches!(append, AtomicAppendError::Store(_)) {
                Err(DeliveryError::AmbiguousAppend(append))
            } else {
                Err(DeliveryError::Append(append))
            }
        }
    }
}

struct AcceptedClaim {
    aid: Aid,
    said: Said,
    wire_digest: [u8; 32],
}

async fn read_marker<S: RawEventStore, SinkError: Error + Send + Sync + 'static>(
    store: &S,
    command: CommandId,
    intent_digest: &[u8; 32],
) -> Result<AcceptedClaim, DeliveryError<S::Error, SinkError>> {
    let stream = store
        .read_stream(&command_stream(command), Version::INITIAL)
        .await
        .map_err(DeliveryError::Read)?;
    futures::pin_mut!(stream);
    let Some(first) = stream.try_next().await.map_err(DeliveryError::Read)? else {
        return Err(DeliveryError::MissingMarker);
    };
    let second = stream.try_next().await.map_err(DeliveryError::Read)?;
    if second.is_some()
        || first.version() != Version::INITIAL
        || first.schema_version() != 1
        || first.event_type() != "selo.command.accepted"
        || first.metadata().is_some()
    {
        return Err(DeliveryError::InvalidMarker);
    }
    let claim = first.payload();
    let Some((aid_raw, rest)) = claim.split_at_checked(44) else {
        return Err(DeliveryError::InvalidMarker);
    };
    let Some((aid_separator, rest)) = rest.split_first() else {
        return Err(DeliveryError::InvalidMarker);
    };
    let Some((said_raw, rest)) = rest.split_at_checked(44) else {
        return Err(DeliveryError::InvalidMarker);
    };
    let Some((said_separator, digests)) = rest.split_first() else {
        return Err(DeliveryError::InvalidMarker);
    };
    let Some((wire_digest, saved_intent_digest)) = digests.split_at_checked(32) else {
        return Err(DeliveryError::InvalidMarker);
    };
    if *aid_separator != 0
        || *said_separator != 0
        || saved_intent_digest != intent_digest
        || digests.len() != 64
    {
        return Err(DeliveryError::InvalidMarker);
    }
    let aid = Aid::new(std::str::from_utf8(aid_raw).map_err(|_| DeliveryError::InvalidMarker)?)
        .map_err(|_| DeliveryError::InvalidMarker)?;
    let said = Said::new(std::str::from_utf8(said_raw).map_err(|_| DeliveryError::InvalidMarker)?)
        .map_err(|_| DeliveryError::InvalidMarker)?;
    let wire_digest = wire_digest
        .try_into()
        .map_err(|_| DeliveryError::InvalidMarker)?;
    Ok(AcceptedClaim {
        aid,
        said,
        wire_digest,
    })
}

pub(crate) async fn read_intent<S: RawEventStore, SinkError: Error + Send + Sync + 'static>(
    store: &S,
    command: CommandId,
) -> Result<Bytes, DeliveryError<S::Error, SinkError>> {
    let stream = store
        .read_stream(&intent_stream(command), Version::INITIAL)
        .await
        .map_err(DeliveryError::Read)?;
    futures::pin_mut!(stream);
    let Some(first) = stream.try_next().await.map_err(DeliveryError::Read)? else {
        return Err(DeliveryError::MissingIntent);
    };
    let second = stream.try_next().await.map_err(DeliveryError::Read)?;
    if second.is_some()
        || first.version() != Version::INITIAL
        || first.schema_version() != 1
        || first.event_type() != "selo.intent.pending"
        || first.payload().is_empty()
    {
        return Err(DeliveryError::InvalidIntent);
    }
    Ok(first.payload_bytes())
}

async fn read_receipt<S: RawEventStore, SinkError: Error + Send + Sync + 'static>(
    store: &S,
    command: CommandId,
    intent_digest: &[u8; 32],
) -> Result<bool, DeliveryError<S::Error, SinkError>> {
    let stream = store
        .read_stream(&receipt_stream(command), Version::INITIAL)
        .await
        .map_err(DeliveryError::Read)?;
    futures::pin_mut!(stream);
    let Some(first) = stream.try_next().await.map_err(DeliveryError::Read)? else {
        return Ok(false);
    };
    let second = stream.try_next().await.map_err(DeliveryError::Read)?;
    if second.is_some()
        || first.version() != Version::INITIAL
        || first.schema_version() != 1
        || first.event_type() != "selo.intent.delivered"
        || first.payload().len() <= intent_digest.len()
        || !first.payload().starts_with(intent_digest)
    {
        return Err(DeliveryError::InvalidReceipt);
    }
    Ok(true)
}
