//! Direct runtime-neutral receive, decide and durable append path.

use futures::TryStreamExt;
use keri_codec::EventMessage;
use mnesis::Version;
use mnesis_store::RawEventStore;
use mnesis_store::import::{AtomicAppend, AtomicAppendError};
use selo_naming::Aid;

use crate::transaction::{
    AppendAcceptanceError, CommandId, CommandResolution, append_acceptance, candidate_stream,
    reconcile_wire, record_candidate_request, request_claim, request_stream,
};
use crate::{KelAggregate, KelError, LoadKelError, load_kel};

/// Factual acceptance outcome. An existing command has already committed its
/// intent but its original `$all` position is not reconstructed here.
#[derive(Debug)]
pub enum ReceiveOutcome<P> {
    /// This call committed the KEL fact, command marker and intent.
    Committed(P),
    /// The exact command marker and its whole atomic transaction were found.
    PreviouslyCommitted,
}

/// Distinct input, store, decision and ambiguous-commit failure domains.
#[derive(Debug, thiserror::Error)]
pub enum ReceiveError<E: std::error::Error + Send + Sync + 'static> {
    /// Raw evidence append failed before decision.
    #[error("candidate evidence append failed: {0}")]
    Candidate(#[source] AppendAcceptanceError<E>),
    /// Candidate evidence append may have succeeded despite an adapter error.
    #[error("candidate evidence append remains ambiguous: {0}")]
    AmbiguousCandidate(#[source] AppendAcceptanceError<E>),
    /// A command ID already names a different candidate, event or intent.
    #[error("command ID already belongs to different evidence or effect")]
    CommandIdCollision,
    /// Evidence or marker lookup failed; commit status cannot be inferred.
    #[error("acceptance lookup failed: {0}")]
    Read(#[source] E),
    /// Raw evidence append and its reconciliation lookup both failed. Both
    /// typed errors are retained because the candidate may have committed.
    #[error("candidate append failed ({append}); reconciliation read failed ({read})")]
    ReconcileCandidate {
        /// Original append failure.
        append: AppendAcceptanceError<E>,
        /// Reconciliation read failure.
        #[source]
        read: E,
    },
    /// Accepted KEL stream did not rehydrate.
    #[error(transparent)]
    Load(#[from] LoadKelError<E>),
    /// Signed candidate failed KEL validation against the loaded head.
    #[error(transparent)]
    Decision(#[from] KelError),
    /// Atomic acceptance append failed with a confirmed or typed result.
    #[error("acceptance append failed: {0}")]
    Append(#[source] AppendAcceptanceError<E>),
    /// An adapter error occurred after append may have committed; marker
    /// lookup did not establish a durable outcome, so no retry is safe yet.
    #[error("acceptance append remains ambiguous: {0}")]
    AmbiguousAcceptance(#[source] AppendAcceptanceError<E>),
    /// The acceptance append failed and its marker could not be read; the
    /// transaction remains ambiguous with both original errors available.
    #[error("acceptance append failed ({append}); reconciliation read failed ({read})")]
    ReconcileAcceptance {
        /// Original append failure.
        append: AppendAcceptanceError<E>,
        /// Reconciliation read failure.
        #[source]
        read: E,
    },
}

/// Retain the raw candidate, load/revalidate the accepted KEL, decide, and
/// atomically append its fact, idempotency marker and outgoing intent.
/// Confirmed KEL conflicts reload and redecide at most twice; an uncertain
/// store result is reconciled by the exact command claim and never blindly
/// retried. A losing fork remains in its raw candidate stream.
///
/// # Errors
/// Preserves typed rejection, collision, confirmed conflict and ambiguous
/// store outcomes. The Bombay host should invoke this same function after
/// admission; actors and notifications are not the durable boundary.
pub async fn accept_candidate<S: AtomicAppend>(
    store: &S,
    aid: Aid,
    command: CommandId,
    wire: Vec<u8>,
    intent: Vec<u8>,
) -> Result<ReceiveOutcome<S::AllPosition>, ReceiveError<S::Error>> {
    match record_candidate_request(store, &aid, command, &wire, &intent).await {
        Ok(_) => {}
        Err(error) => {
            let resolution = match candidate_resolution(store, &aid, command, &wire, &intent).await
            {
                Ok(resolution) => resolution,
                Err(read) => {
                    return Err(ReceiveError::ReconcileCandidate {
                        append: error,
                        read,
                    });
                }
            };
            match resolution {
                CommandResolution::Matches => {}
                CommandResolution::Different => return Err(ReceiveError::CommandIdCollision),
                CommandResolution::Missing => {
                    return if matches!(
                        error,
                        AppendAcceptanceError::Atomic(AtomicAppendError::Store(_))
                    ) {
                        Err(ReceiveError::AmbiguousCandidate(error))
                    } else {
                        Err(ReceiveError::Candidate(error))
                    };
                }
            }
        }
    }

    let (message, rest) = EventMessage::parse(&wire)
        .map_err(KelError::from)
        .map_err(ReceiveError::Decision)?;
    if !rest.is_empty() {
        return Err(ReceiveError::Decision(KelError::TrailingBytes));
    }
    let said = message.event().said();
    let marker = reconcile_wire(store, &aid, command, said, &wire, &intent)
        .await
        .map_err(ReceiveError::Read)?;
    match marker {
        CommandResolution::Matches => return Ok(ReceiveOutcome::PreviouslyCommitted),
        CommandResolution::Different => return Err(ReceiveError::CommandIdCollision),
        CommandResolution::Missing => {}
    }

    for attempt in 0..=2 {
        let root = load_kel(store, aid.clone()).await?;
        let decided = KelAggregate::decide(&root, wire.clone())?;
        let accepted = decided
            .into_iter()
            .next()
            .ok_or(ReceiveError::Decision(KelError::Corrupt))?;
        match append_acceptance(store, &root, &accepted, command, intent.clone()).await {
            Ok(position) => return Ok(ReceiveOutcome::Committed(position)),
            Err(error) => {
                let resolution =
                    match reconcile_wire(store, &aid, command, said, &wire, &intent).await {
                        Ok(resolution) => resolution,
                        Err(read) => {
                            return Err(ReceiveError::ReconcileAcceptance {
                                append: error,
                                read,
                            });
                        }
                    };
                match resolution {
                    CommandResolution::Matches => return Ok(ReceiveOutcome::PreviouslyCommitted),
                    CommandResolution::Different => return Err(ReceiveError::CommandIdCollision),
                    CommandResolution::Missing => {}
                }
                if matches!(
                    error,
                    AppendAcceptanceError::Atomic(AtomicAppendError::Conflict { .. })
                ) {
                    if attempt < 2 {
                        continue;
                    }
                    return Err(ReceiveError::Append(error));
                }
                return if matches!(
                    error,
                    AppendAcceptanceError::Atomic(AtomicAppendError::Store(_))
                ) {
                    Err(ReceiveError::AmbiguousAcceptance(error))
                } else {
                    Err(ReceiveError::Append(error))
                };
            }
        }
    }
    unreachable!("bounded loop returns on its final attempt")
}

async fn candidate_resolution<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    command: CommandId,
    wire: &[u8],
    intent: &[u8],
) -> Result<CommandResolution, S::Error> {
    let key = candidate_stream(aid, command);
    let stream = store.read_stream(&key, Version::INITIAL).await?;
    futures::pin_mut!(stream);
    let first = stream.try_next().await?;
    let second = stream.try_next().await?;
    let request = store
        .read_stream(&request_stream(command), Version::INITIAL)
        .await?;
    futures::pin_mut!(request);
    let saved = request.try_next().await?;
    let extra = request.try_next().await?;
    let (first, saved) = match (first, saved) {
        (Some(first), Some(saved)) => (first, saved),
        (None, None) => return Ok(CommandResolution::Missing),
        _ => return Ok(CommandResolution::Different),
    };
    if second.is_some()
        || first.version() != Version::INITIAL
        || first.schema_version() != 1
        || first.event_type() != "selo.candidate.observed"
        || first.payload() != wire
        || extra.is_some()
        || saved.version() != Version::INITIAL
        || saved.schema_version() != 1
        || saved.event_type() != "selo.request.observed"
        || saved.payload() != request_claim(aid, wire, intent)
    {
        Ok(CommandResolution::Different)
    } else {
        Ok(CommandResolution::Matches)
    }
}
