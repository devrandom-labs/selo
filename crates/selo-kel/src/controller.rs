//! Controller rotation boundary: accepted KEL fact before device promotion.

use std::error::Error;
use std::future::Future;

use futures::TryStreamExt;
use keri_codec::{EventMessage, EventMessageError};
use keri_events::KeriEvent;
use mnesis::Version;
use mnesis_store::import::AtomicAppend;
use mnesis_store::{RawEventStore, StreamKey};
use selo_naming::{Aid, Said};

use crate::delivery::read_intent;
use crate::transaction::{CommandId, CommandResolution, candidate_stream, reconcile_wire};
use crate::{
    DeliveryError, DeliveryOutcome, KelState, LoadKelError, ReceiveError, ReceiveOutcome,
    accept_candidate, deliver_intent, identifier_qb64, load_kel,
};

const INTENT_MAGIC: &[u8] = b"selo.custody.promote.v1\0";
const TICKET_LIMIT: usize = 4096;
const WIRE_LIMIT: usize = 1_048_576;

/// An exact signed rotation and an opaque, device-scoped promotion ticket.
/// The ticket is a non-secret handle; the device or client SDK owns keys and
/// approval policy. Construction checks wire shape; A21 authenticates the
/// rotation against the accepted KEL at submission.
pub struct PreparedRotation {
    aid: Aid,
    said: Said,
    prior_said: Said,
    next_sn: u128,
    wire: Vec<u8>,
    ticket: Vec<u8>,
}

/// Invalid input before a rotation reaches durable acceptance.
#[derive(Debug, thiserror::Error)]
pub enum PrepareRotationError {
    /// A rotation frame must fit the selected one-mebibyte profile.
    #[error("rotation frame is empty or exceeds one mebibyte")]
    FrameLength,
    /// The exact frame failed canonical parsing or attachment extraction.
    #[error(transparent)]
    Wire(#[from] EventMessageError),
    /// A parsed message was not a `rot` event.
    #[error("prepared controller event must be a rotation")]
    WrongKind,
    /// One command must contain exactly one framed rotation.
    #[error("rotation frame has trailing bytes")]
    TrailingBytes,
    /// The device ticket is absent or exceeds this profile's bound.
    #[error("promotion ticket is empty or exceeds 4096 bytes")]
    TicketLength,
    /// A parsed AID or SAID could not be represented at the Selo boundary.
    #[error("rotation has an invalid AID or SAID")]
    Identifier,
}

impl PreparedRotation {
    /// Check exact V1 wire shape and bind this opaque ticket to its parsed
    /// AID and rotation SAID. The KEL fold still decides authentication.
    ///
    /// # Errors
    /// Rejects malformed, oversized, non-rotation or trailing wire.
    pub fn new(wire: Vec<u8>, ticket: Vec<u8>) -> Result<Self, PrepareRotationError> {
        if wire.is_empty() || wire.len() > WIRE_LIMIT {
            return Err(PrepareRotationError::FrameLength);
        }
        if ticket.is_empty() || ticket.len() > TICKET_LIMIT {
            return Err(PrepareRotationError::TicketLength);
        }
        let (message, remainder) = EventMessage::parse(&wire)?;
        if !remainder.is_empty() {
            return Err(PrepareRotationError::TrailingBytes);
        }
        let KeriEvent::Rotation(rotation) = message.event() else {
            return Err(PrepareRotationError::WrongKind);
        };
        let aid = Aid::new(identifier_qb64(message.event().prefix()))
            .map_err(|_| PrepareRotationError::Identifier)?;
        let said = Said::new(message.event().said().to_qb64())
            .map_err(|_| PrepareRotationError::Identifier)?;
        let prior_said = Said::new(rotation.prior_event_said().to_qb64())
            .map_err(|_| PrepareRotationError::Identifier)?;
        let next_sn = message.event().sn().value();
        Ok(Self {
            aid,
            said,
            prior_said,
            next_sn,
            wire,
            ticket,
        })
    }

    /// The AID claimed by this still-unverified rotation.
    #[must_use]
    pub const fn aid(&self) -> &Aid {
        &self.aid
    }

    /// The SAID claimed by this still-unverified rotation.
    #[must_use]
    pub const fn said(&self) -> &Said {
        &self.said
    }

    /// The accepted predecessor named by this still-unverified rotation.
    #[must_use]
    pub const fn prior_said(&self) -> &Said {
        &self.prior_said
    }

    /// The KERI sequence claimed by this still-unverified rotation.
    #[must_use]
    pub const fn next_sn(&self) -> u128 {
        self.next_sn
    }
}

/// Exact public context sent to a separately approved device or client SDK.
/// It contains no key material and cannot request arbitrary-byte signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationRequest {
    aid: Aid,
    command: CommandId,
    prior_said: Said,
    next_sn: u128,
}

impl RotationRequest {
    /// The accepted controller AID.
    #[must_use]
    pub const fn aid(&self) -> &Aid {
        &self.aid
    }

    /// Stable idempotency key for this exact operation.
    #[must_use]
    pub const fn command(&self) -> CommandId {
        self.command
    }

    /// Latest accepted KEL event SAID.
    #[must_use]
    pub const fn prior_said(&self) -> &Said {
        &self.prior_said
    }

    /// Required next KERI sequence number.
    #[must_use]
    pub const fn next_sn(&self) -> u128 {
        self.next_sn
    }
}

/// Device or SDK boundary that applies its own local user-approval policy.
pub trait RotationPreparer {
    /// Device permission, key custody, or availability failure.
    type Error: Error + Send + Sync + 'static;

    /// Prepare exactly one signed rotation and an opaque promotion ticket.
    fn prepare(
        &self,
        request: RotationRequest,
    ) -> impl Future<Output = Result<PreparedRotation, Self::Error>> + Send;
}

/// Failure before submitting any KEL candidate or outbox intent.
#[derive(Debug, thiserror::Error)]
pub enum PrepareWorkflowError<StoreError, DeviceError>
where
    StoreError: Error + Send + Sync + 'static,
    DeviceError: Error + Send + Sync + 'static,
{
    /// Accepted KEL cannot be loaded or verified.
    #[error("accepted KEL load failed: {0}")]
    Load(#[source] LoadKelError<StoreError>),
    /// No accepted inception is available to rotate.
    #[error("controller has no accepted inception")]
    MissingInception,
    /// The sequence number cannot advance.
    #[error("controller sequence exhausted")]
    SequenceExhausted,
    /// The device did not approve or could not prepare the exact request.
    #[error("rotation device preparation failed: {0}")]
    Device(#[source] DeviceError),
    /// The returned signed frame addresses a different accepted head.
    #[error("prepared rotation does not match the accepted head")]
    MismatchedPrepared,
}

/// Ask an approving device to prepare the exact successor of the accepted
/// KEL head. The device owns user approval and keys; this function performs
/// no durable write. Submission must still authenticate the signed frame.
///
/// # Errors
/// Returns KEL load, missing head, sequence, device or mismatched-frame failure.
pub async fn prepare_rotation<S, D>(
    store: &S,
    aid: Aid,
    command: CommandId,
    device: &D,
) -> Result<PreparedRotation, PrepareWorkflowError<S::Error, D::Error>>
where
    S: RawEventStore,
    D: RotationPreparer + Sync,
{
    let root = load_kel(store, aid.clone())
        .await
        .map_err(PrepareWorkflowError::Load)?;
    let KelState::Live(snapshot) = root.state() else {
        return Err(PrepareWorkflowError::MissingInception);
    };
    let view = snapshot.view();
    let next_sn = view
        .sn()
        .value()
        .checked_add(1)
        .ok_or(PrepareWorkflowError::SequenceExhausted)?;
    let prior_said = Said::new(view.latest_said().to_qb64())
        .map_err(|_| PrepareWorkflowError::MismatchedPrepared)?;
    let request = RotationRequest {
        aid: aid.clone(),
        command,
        prior_said: prior_said.clone(),
        next_sn,
    };
    let prepared = device
        .prepare(request)
        .await
        .map_err(PrepareWorkflowError::Device)?;
    if prepared.aid != aid || prepared.prior_said != prior_said || prepared.next_sn != next_sn {
        return Err(PrepareWorkflowError::MismatchedPrepared);
    }
    Ok(prepared)
}

/// Submission failure before a device is told to advance its key generation.
#[derive(Debug, thiserror::Error)]
pub enum RotationError<E: Error + Send + Sync + 'static> {
    /// The addressed aggregate differs from the parsed rotation AID.
    #[error("prepared rotation belongs to another AID")]
    WrongAid,
    /// The signed KEL candidate or durable transaction failed.
    #[error(transparent)]
    Receive(#[from] ReceiveError<E>),
}

/// Accept a prepared signed rotation and atomically commit its device
/// promotion intent alongside the KEL fact and command marker. Device state
/// must remain at its prior generation until `promote_rotation` confirms a
/// committed intent and obtains a durable receipt.
///
/// # Errors
/// Returns wrong-AID, KEL rejection, store conflict or ambiguous append.
pub async fn submit_rotation<S: AtomicAppend>(
    store: &S,
    aid: Aid,
    command: CommandId,
    prepared: PreparedRotation,
) -> Result<ReceiveOutcome<S::AllPosition>, RotationError<S::Error>> {
    if aid != prepared.aid {
        return Err(RotationError::WrongAid);
    }
    let intent = PromotionIntent {
        aid: prepared.aid,
        said: prepared.said,
        ticket: prepared.ticket,
    };
    Ok(accept_candidate(store, aid, command, prepared.wire, intent.encode()).await?)
}

/// A typed, owned device promotion command decoded from a committed intent.
/// It contains no root salt or private key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotionIntent {
    aid: Aid,
    said: Said,
    ticket: Vec<u8>,
}

impl PromotionIntent {
    /// The exact AID whose accepted rotation authorizes promotion.
    #[must_use]
    pub const fn aid(&self) -> &Aid {
        &self.aid
    }

    /// The exact accepted rotation SAID.
    #[must_use]
    pub const fn said(&self) -> &Said {
        &self.said
    }

    /// Opaque, device-scoped ticket; it cannot itself sign event bytes.
    #[must_use]
    pub fn ticket(&self) -> &[u8] {
        &self.ticket
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(INTENT_MAGIC.len() + 88 + self.ticket.len());
        bytes.extend_from_slice(INTENT_MAGIC);
        bytes.extend_from_slice(self.aid.as_ref());
        bytes.extend_from_slice(self.said.as_str().as_bytes());
        bytes.extend_from_slice(&self.ticket);
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let suffix = bytes.strip_prefix(INTENT_MAGIC)?;
        let (aid_raw, suffix) = suffix.split_at_checked(44)?;
        let (said_raw, suffix) = suffix.split_at_checked(44)?;
        let ticket = suffix;
        if ticket.is_empty() || ticket.len() > TICKET_LIMIT {
            return None;
        }
        let aid = Aid::new(std::str::from_utf8(aid_raw).ok()?).ok()?;
        let said = Said::new(std::str::from_utf8(said_raw).ok()?).ok()?;
        Some(Self {
            aid,
            said,
            ticket: ticket.to_vec(),
        })
    }
}

/// Client or hardware boundary for an idempotent key-generation promotion.
/// Implementations must reject unapproved `(command, AID, SAID, ticket)`
/// tuples, and must not expose a generic arbitrary-byte signing operation.
pub trait PromotionSink {
    /// Device or client permission/availability failure.
    type Error: Error + Send + Sync + 'static;

    /// Apply an already committed rotation, idempotently by command ID.
    fn promote(
        &self,
        command: CommandId,
        intent: PromotionIntent,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + Send;
}

/// Verification or device failure after a committed outbox is read.
#[derive(Debug, thiserror::Error)]
pub enum PromotionFailure<StoreError, DeviceError>
where
    StoreError: Error + Send + Sync + 'static,
    DeviceError: Error + Send + Sync + 'static,
{
    /// The outbox payload is not the selected custody intent schema.
    #[error("committed outbox has invalid promotion intent")]
    InvalidIntent,
    /// The raw candidate, command marker or rotation SAID disagrees with
    /// the outbox; a device must not advance on this record.
    #[error("promotion intent has no matching accepted rotation marker")]
    InvalidClaim,
    /// A durable candidate or marker read failed.
    #[error("promotion evidence read failed: {0}")]
    Read(#[source] StoreError),
    /// The device did not approve or acknowledge promotion.
    #[error("device promotion failed: {0}")]
    Device(#[source] DeviceError),
}

/// Deliver a committed rotation intent to the device, then persist its
/// acknowledgement. A rejected or ambiguous KEL append never calls the
/// device. After a crash, a committed outbox is safe to retry with the same
/// command ID; the device must deduplicate it.
///
/// # Errors
/// Returns typed committed-intent, evidence, device and receipt failures.
pub async fn promote_rotation<S, D>(
    store: &S,
    command: CommandId,
    device: &D,
) -> Result<
    DeliveryOutcome<S::AllPosition>,
    DeliveryError<S::Error, PromotionFailure<S::Error, D::Error>>,
>
where
    S: AtomicAppend,
    D: PromotionSink + Sync,
{
    let payload = read_intent::<S, PromotionFailure<S::Error, D::Error>>(store, command).await?;
    let intent = PromotionIntent::decode(&payload)
        .ok_or(DeliveryError::Sink(PromotionFailure::InvalidIntent))?;
    verify_promotion_claim(store, command, &intent, &payload)
        .await
        .map_err(DeliveryError::Sink)?;
    deliver_intent(store, command, move |id, delivered| async move {
        if delivered != payload {
            return Err(PromotionFailure::InvalidClaim);
        }
        device
            .promote(id, intent)
            .await
            .map_err(PromotionFailure::Device)
    })
    .await
}

async fn verify_promotion_claim<S: RawEventStore, E: Error + Send + Sync + 'static>(
    store: &S,
    command: CommandId,
    intent: &PromotionIntent,
    payload: &[u8],
) -> Result<(), PromotionFailure<S::Error, E>> {
    let key: StreamKey = candidate_stream(&intent.aid, command);
    let stream = store
        .read_stream(&key, Version::INITIAL)
        .await
        .map_err(PromotionFailure::Read)?;
    futures::pin_mut!(stream);
    let first = stream
        .try_next()
        .await
        .map_err(PromotionFailure::Read)?
        .ok_or(PromotionFailure::InvalidClaim)?;
    let second = stream.try_next().await.map_err(PromotionFailure::Read)?;
    if second.is_some()
        || first.version() != Version::INITIAL
        || first.schema_version() != 1
        || first.event_type() != "selo.candidate.observed"
    {
        return Err(PromotionFailure::InvalidClaim);
    }
    let wire = first.payload();
    let (message, remainder) =
        EventMessage::parse(wire).map_err(|_| PromotionFailure::InvalidClaim)?;
    if !remainder.is_empty()
        || !matches!(message.event(), KeriEvent::Rotation(_))
        || identifier_qb64(message.event().prefix()) != intent.aid.as_str()
        || message.event().said().to_qb64() != intent.said.as_str()
    {
        return Err(PromotionFailure::InvalidClaim);
    }
    let marker = reconcile_wire(
        store,
        &intent.aid,
        command,
        message.event().said(),
        wire,
        payload,
    )
    .await
    .map_err(PromotionFailure::Read)?;
    if marker == CommandResolution::Matches {
        Ok(())
    } else {
        Err(PromotionFailure::InvalidClaim)
    }
}
