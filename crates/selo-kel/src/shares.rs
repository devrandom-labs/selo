//! Deterministic assembly of retained controller signature shares.

use std::collections::BTreeSet;
use std::error::Error;

use bytes::Bytes;
use cesr::core::counter::CounterCodeV1;
use cesr_stream::ParseError;
use cesr_stream::encode::EncodeCount;
use futures::TryStreamExt;
use keri_codec::{EventMessage, EventMessageError};
use mnesis::Version;
use mnesis_store::RawEventStore;
use selo_naming::Aid;

use crate::identifier_qb64;
use crate::transaction::{CommandId, candidate_stream, request_claim, request_stream};

const MAX_SHARE_FRAMES: usize = 64;
const MAX_ASSEMBLED_BYTES: usize = 1_048_576;

/// Read, framing, body-binding and output-bound failures while assembling
/// previously observed controller signature shares.
#[derive(Debug, thiserror::Error)]
pub enum ShareAssemblyError<E: Error + Send + Sync + 'static> {
    /// At least one and at most 64 share commands are required.
    #[error("controller share count must be between 1 and 64")]
    ShareCount,
    /// A retained candidate stream could not be read.
    #[error("controller share read failed: {0}")]
    Read(#[source] E),
    /// The named command lacks exactly one version-1 raw candidate fact.
    #[error("controller share candidate fact is missing or corrupt")]
    CorruptCandidate,
    /// A signed frame failed canonical parsing.
    #[error(transparent)]
    Wire(#[from] EventMessageError),
    /// The frame addresses another AID.
    #[error("controller share addresses a different AID")]
    WrongAid,
    /// Share frames sign different serialized event bodies.
    #[error("controller shares sign different event bodies")]
    DifferentBody,
    /// A share frame has no selected evidence, or a controller-only merge
    /// would drop witness receipts.
    #[error("share frame has no selected signatures or receipts")]
    WrongEvidence,
    /// The V1 signature group count cannot be encoded.
    #[error(transparent)]
    Group(#[from] ParseError),
    /// The merged frame exceeds Selo's one-mebibyte signed-frame limit.
    #[error("assembled controller frame exceeds one mebibyte")]
    FrameLength,
}

/// Assemble one V1 controller signature group from exact raw candidates
/// already retained under separate command IDs. Each frame must address the
/// same AID and sign byte-identical event bodies. Exact duplicate signatures
/// are removed; the stable qb64 order makes retries byte-identical. This
/// operation does not authenticate the merged signatures or accept a KEL fact;
/// pass its result through `accept_candidate` under a distinct aggregate
/// command ID so the ordinary atomic marker/intent transaction decides it.
///
/// # Errors
/// Rejects missing/corrupt candidate facts, mixed bodies, unexpected witness
/// material and resource limits without changing accepted state.
pub async fn assemble_controller_shares<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    commands: &[CommandId],
) -> Result<Vec<u8>, ShareAssemblyError<S::Error>> {
    assemble(store, aid, commands, false).await
}

/// Assemble retained controller signatures and delayed indexed witness
/// receipts over the same exact V1 event body. Each source command is an
/// immutable candidate/request observation; the resulting frame must still
/// be authenticated and accepted under a separate aggregate command ID.
///
/// # Errors
/// Rejects mismatched body/AID, missing or unclaimed facts, malformed
/// attachment evidence, and configured input/output limits.
pub async fn assemble_event_evidence<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    commands: &[CommandId],
) -> Result<Vec<u8>, ShareAssemblyError<S::Error>> {
    assemble(store, aid, commands, true).await
}

async fn assemble<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    commands: &[CommandId],
    include_witness: bool,
) -> Result<Vec<u8>, ShareAssemblyError<S::Error>> {
    if commands.is_empty() || commands.len() > MAX_SHARE_FRAMES {
        return Err(ShareAssemblyError::ShareCount);
    }
    let mut body: Option<Vec<u8>> = None;
    let mut controllers = BTreeSet::new();
    let mut witnesses = BTreeSet::new();
    for command in commands {
        let wire = load_observed_wire(store, aid, *command).await?;
        let (message, remainder) = EventMessage::parse(&wire)?;
        if !remainder.is_empty() {
            return Err(ShareAssemblyError::CorruptCandidate);
        }
        if identifier_qb64(message.event().prefix()) != aid.as_str() {
            return Err(ShareAssemblyError::WrongAid);
        }
        if (message.sigs().is_empty() && message.wigs().is_empty())
            || (!include_witness && (message.sigs().is_empty() || !message.wigs().is_empty()))
        {
            return Err(ShareAssemblyError::WrongEvidence);
        }
        if let Some(original) = &body {
            if original != message.body() {
                return Err(ShareAssemblyError::DifferentBody);
            }
        } else {
            body = Some(message.body().to_vec());
        }
        controllers.extend(message.sigs().iter().map(cesr::Siger::to_qb64));
        witnesses.extend(message.wigs().iter().map(cesr::Siger::to_qb64));
    }
    if controllers.is_empty() {
        return Err(ShareAssemblyError::WrongEvidence);
    }
    let mut output = body.ok_or(ShareAssemblyError::ShareCount)?;
    for (code, signatures) in [
        (CounterCodeV1::ControllerIdxSigs, &controllers),
        (CounterCodeV1::WitnessIdxSigs, &witnesses),
    ] {
        if signatures.is_empty() {
            continue;
        }
        let count = u32::try_from(signatures.len()).map_err(|_| ShareAssemblyError::FrameLength)?;
        let counter = code.encode_count(count)?;
        let initial_size = output
            .len()
            .checked_add(counter.len())
            .ok_or(ShareAssemblyError::FrameLength)?;
        let size = signatures
            .iter()
            .try_fold(initial_size, |size, signature| {
                size.checked_add(signature.len())
                    .ok_or(ShareAssemblyError::FrameLength)
            })?;
        if size > MAX_ASSEMBLED_BYTES {
            return Err(ShareAssemblyError::FrameLength);
        }
        output.extend_from_slice(&counter);
        for signature in signatures {
            output.extend_from_slice(signature.as_bytes());
        }
    }
    Ok(output)
}

async fn load_observed_wire<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    command: CommandId,
) -> Result<Bytes, ShareAssemblyError<S::Error>> {
    let stream = store
        .read_stream(&candidate_stream(aid, command), Version::INITIAL)
        .await
        .map_err(ShareAssemblyError::Read)?;
    futures::pin_mut!(stream);
    let first = stream
        .try_next()
        .await
        .map_err(ShareAssemblyError::Read)?
        .ok_or(ShareAssemblyError::CorruptCandidate)?;
    let extra = stream.try_next().await.map_err(ShareAssemblyError::Read)?;
    if extra.is_some()
        || first.version() != Version::INITIAL
        || first.schema_version() != 1
        || first.event_type() != "selo.candidate.observed"
        || first.payload().is_empty()
        || first.payload().len() > MAX_ASSEMBLED_BYTES
    {
        return Err(ShareAssemblyError::CorruptCandidate);
    }
    let request = store
        .read_stream(&request_stream(command), Version::INITIAL)
        .await
        .map_err(ShareAssemblyError::Read)?;
    futures::pin_mut!(request);
    let saved = request
        .try_next()
        .await
        .map_err(ShareAssemblyError::Read)?
        .ok_or(ShareAssemblyError::CorruptCandidate)?;
    let request_extra = request.try_next().await.map_err(ShareAssemblyError::Read)?;
    if request_extra.is_some()
        || saved.version() != Version::INITIAL
        || saved.schema_version() != 1
        || saved.event_type() != "selo.request.observed"
        || !saved
            .payload()
            .starts_with(&request_claim(aid, first.payload(), &[]))
    {
        return Err(ShareAssemblyError::CorruptCandidate);
    }
    Ok(first.payload_bytes())
}
