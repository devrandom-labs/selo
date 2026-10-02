//! One atomic append boundary for a KEL fact, command identity and intent.

use bytes::Bytes;
use futures::TryStreamExt;
use keri_events::Said;
use mnesis::{AggregateRoot, Version};
use mnesis_store::envelope::{EnvelopeError, PendingEnvelope, pending_envelope};
use mnesis_store::import::{AtomicAppend, AtomicAppendError, PlannedAppend};
use mnesis_store::{RawEventStore, StreamKey};
use selo_naming::Aid;

use crate::{AcceptedKelEvent, KelAggregate, identifier_qb64};

/// Application command identity, separate from the AID, event SAID,
/// protocol sequence and Mnesis stream version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommandId([u8; 16]);

impl CommandId {
    /// An application-generated stable command ID for retries.
    #[must_use]
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Exact bytes persisted as the command marker's stream suffix.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Distinct accepted KEL, command-marker and outgoing-intent stream keys.
/// A store adapter may use these keys for recovery and committed-log routing.
#[must_use]
pub fn acceptance_streams(aid: &Aid, command: CommandId) -> (StreamKey, StreamKey, StreamKey) {
    (
        kel_stream(aid),
        command_stream(command),
        intent_stream(command),
    )
}

pub(crate) fn command_stream(command: CommandId) -> StreamKey {
    let mut marker = b"selo/command/".to_vec();
    marker.extend_from_slice(command.as_bytes());
    StreamKey::from_bytes(marker)
}

pub(crate) fn intent_stream(command: CommandId) -> StreamKey {
    let mut outbox = b"selo/intent/".to_vec();
    outbox.extend_from_slice(command.as_bytes());
    StreamKey::from_bytes(outbox)
}

pub(crate) fn request_stream(command: CommandId) -> StreamKey {
    let mut key = b"selo/request/".to_vec();
    key.extend_from_slice(command.as_bytes());
    StreamKey::from_bytes(key)
}

pub(crate) fn request_claim(aid: &Aid, wire: &[u8], intent: &[u8]) -> Vec<u8> {
    let digest = blake3::hash(wire);
    let mut claim = Vec::with_capacity(aid.as_ref().len() + 33 + intent.len());
    claim.extend_from_slice(aid.as_ref());
    claim.push(0);
    claim.extend_from_slice(digest.as_bytes());
    claim.extend_from_slice(intent);
    claim
}

pub(crate) fn kel_stream(aid: &Aid) -> StreamKey {
    let mut key = b"selo/kel/".to_vec();
    key.extend_from_slice(aid.as_ref());
    StreamKey::from_bytes(key)
}

/// Durable raw-candidate stream. Each command ID gets its own immutable
/// evidence fact, including when its KERI event loses the canonical CAS.
#[must_use]
pub fn candidate_stream(aid: &Aid, command: CommandId) -> StreamKey {
    let mut key = b"selo/evidence/".to_vec();
    key.extend_from_slice(aid.as_ref());
    key.push(b'/');
    key.extend_from_slice(command.as_bytes());
    StreamKey::from_bytes(key)
}

/// Failure domains for the three-stream acceptance transaction.
#[derive(Debug, thiserror::Error)]
pub enum AppendAcceptanceError<E: std::error::Error + Send + Sync + 'static> {
    /// The decision fact belongs to another AID root.
    #[error("accepted fact belongs to another AID root")]
    WrongRoot,
    /// No additional store version can be assigned.
    #[error("KEL storage version exhausted")]
    VersionExhausted,
    /// An outgoing intent must carry a durable payload.
    #[error("outgoing intent is empty")]
    EmptyIntent,
    /// The selected direct profile bounds one serialized outgoing intent.
    #[error("outgoing intent exceeds one mebibyte")]
    IntentTooLarge,
    /// Raw candidate is empty or exceeds this initial one-megabyte bound.
    #[error("raw KEL candidate is empty or too large")]
    CandidateLength,
    /// Mnesis rejected an event envelope.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// The atomic adapter rejected or could not complete the transaction.
    #[error(transparent)]
    Atomic(#[from] AtomicAppendError<E>),
    /// Three writes were submitted but the adapter returned no position.
    #[error("atomic append returned no position for nonempty transaction")]
    MissingPosition,
}

/// Retain exact raw evidence before deciding or selecting the canonical KEL
/// head. Competing SAIDs remain in separate immutable candidate streams.
/// Duplicate command IDs conflict with the original evidence fact.
///
/// # Errors
/// Rejects an empty/oversized frame, invalid envelope or adapter failure.
pub async fn record_candidate<S: AtomicAppend>(
    store: &S,
    aid: &Aid,
    command: CommandId,
    wire: &[u8],
) -> Result<S::AllPosition, AppendAcceptanceError<S::Error>> {
    if wire.is_empty() || wire.len() > 1_048_576 {
        return Err(AppendAcceptanceError::CandidateLength);
    }
    let write = PlannedAppend {
        target: candidate_stream(aid, command),
        expected_version: None,
        head: envelope(Version::INITIAL, "selo.candidate.observed", wire)?,
        tail: Vec::new(),
    };
    store
        .atomic_append_many(&[write])
        .await?
        .ok_or(AppendAcceptanceError::MissingPosition)
}

/// Atomically retain a service request's raw wire and outgoing intent before
/// deciding it. The global command stream prevents a rejected command ID
/// from being reused with a different AID, wire or intent. The raw candidate
/// remains in its own immutable evidence stream.
pub(crate) async fn record_candidate_request<S: AtomicAppend>(
    store: &S,
    aid: &Aid,
    command: CommandId,
    wire: &[u8],
    intent: &[u8],
) -> Result<S::AllPosition, AppendAcceptanceError<S::Error>> {
    if wire.is_empty() || wire.len() > 1_048_576 {
        return Err(AppendAcceptanceError::CandidateLength);
    }
    if intent.len() > 1_048_576 {
        return Err(AppendAcceptanceError::IntentTooLarge);
    }
    let writes = [
        PlannedAppend {
            target: candidate_stream(aid, command),
            expected_version: None,
            head: envelope(Version::INITIAL, "selo.candidate.observed", wire)?,
            tail: Vec::new(),
        },
        PlannedAppend {
            target: request_stream(command),
            expected_version: None,
            head: envelope(
                Version::INITIAL,
                "selo.request.observed",
                &request_claim(aid, wire, intent),
            )?,
            tail: Vec::new(),
        },
    ];
    store
        .atomic_append_many(&writes)
        .await?
        .ok_or(AppendAcceptanceError::MissingPosition)
}

/// Commit the accepted KEL fact, idempotency marker and outgoing intent in
/// one Mnesis atomic multi-stream append. A confirmed conflict means nothing
/// landed; a store error may be ambiguous and requires command-ID lookup.
/// The caller must have loaded `root` from its accepted KEL stream and made
/// `accepted` by `KelAggregate::decide` against that same root.
///
/// # Errors
/// Returns the exact validation, conflict or store failure domain. The
/// operation never sends the intent; a committed-log consumer does that.
pub async fn append_acceptance<S: AtomicAppend>(
    store: &S,
    root: &AggregateRoot<KelAggregate>,
    accepted: &AcceptedKelEvent,
    command: CommandId,
    intent: Vec<u8>,
) -> Result<S::AllPosition, AppendAcceptanceError<S::Error>> {
    if identifier_qb64(accepted.event().prefix()) != root.id().as_str() {
        return Err(AppendAcceptanceError::WrongRoot);
    }
    if intent.is_empty() {
        return Err(AppendAcceptanceError::EmptyIntent);
    }
    if intent.len() > 1_048_576 {
        return Err(AppendAcceptanceError::IntentTooLarge);
    }
    let next = match root.version() {
        Some(head) => head.next().ok_or(AppendAcceptanceError::VersionExhausted)?,
        None => Version::INITIAL,
    };
    let (kel, marker, outbox) = acceptance_streams(root.id(), command);
    let writes = [
        PlannedAppend {
            target: kel,
            expected_version: root.version(),
            head: envelope(next, "selo.kel.accepted", accepted.wire())?,
            tail: Vec::new(),
        },
        PlannedAppend {
            target: marker,
            expected_version: None,
            head: envelope(
                Version::INITIAL,
                "selo.command.accepted",
                &marker_claim(root.id(), accepted.event().said(), accepted.wire(), &intent),
            )?,
            tail: Vec::new(),
        },
        PlannedAppend {
            target: outbox,
            expected_version: None,
            head: envelope(Version::INITIAL, "selo.intent.pending", &intent)?,
            tail: Vec::new(),
        },
    ];
    store
        .atomic_append_many(&writes)
        .await?
        .ok_or(AppendAcceptanceError::MissingPosition)
}

/// Result of reading the durable command marker after an uncertain append.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandResolution {
    /// No marker is visible; the caller must apply its adapter's ambiguity
    /// policy before retrying because a concurrent commit may still surface.
    Missing,
    /// The atomic transaction committed this exact AID, event and intent.
    Matches,
    /// This ID was already used for another event or intent, or the marker
    /// stream is corrupt. It must never be treated as a retry success.
    Different,
}

/// Check whether a committed command marker names the exact AID, KERI event
/// and outgoing intent for an ambiguous result. The store's `AtomicAppend`
/// contract then establishes that all three streams committed together.
///
/// # Errors
/// Returns the adapter's typed read failure without guessing commit status.
pub async fn reconcile_command<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    command: CommandId,
    accepted: &AcceptedKelEvent,
    intent: &[u8],
) -> Result<CommandResolution, S::Error> {
    reconcile_wire(
        store,
        aid,
        command,
        accepted.event().said(),
        accepted.wire(),
        intent,
    )
    .await
}

pub(crate) async fn reconcile_wire<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    command: CommandId,
    said: &Said<'_>,
    wire: &[u8],
    intent: &[u8],
) -> Result<CommandResolution, S::Error> {
    let (_, marker, _) = acceptance_streams(aid, command);
    let stream = store.read_stream(&marker, Version::INITIAL).await?;
    futures::pin_mut!(stream);
    let Some(first) = stream.try_next().await? else {
        return Ok(CommandResolution::Missing);
    };
    let second = stream.try_next().await?;
    let expected = marker_claim(aid, said, wire, intent);
    if second.is_some()
        || first.version() != Version::INITIAL
        || first.schema_version() != 1
        || first.event_type() != "selo.command.accepted"
        || first.payload() != expected
    {
        Ok(CommandResolution::Different)
    } else {
        Ok(CommandResolution::Matches)
    }
}

fn marker_claim(aid: &Aid, said: &Said<'_>, wire: &[u8], intent: &[u8]) -> Vec<u8> {
    let said = said.to_qb64();
    let wire_digest = blake3::hash(wire);
    let intent_digest = blake3::hash(intent);
    let mut claim = Vec::with_capacity(aid.as_ref().len() + said.len() + 66);
    claim.extend_from_slice(aid.as_ref());
    claim.push(0);
    claim.extend_from_slice(said.as_bytes());
    claim.push(0);
    claim.extend_from_slice(wire_digest.as_bytes());
    claim.extend_from_slice(intent_digest.as_bytes());
    claim
}

fn envelope(
    version: Version,
    event_type: &'static str,
    payload: &[u8],
) -> Result<PendingEnvelope, EnvelopeError> {
    pending_envelope(version)
        .event_type(event_type)
        .payload(Bytes::copy_from_slice(payload))
        .build()
}
