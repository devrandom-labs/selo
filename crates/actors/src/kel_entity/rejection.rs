//! Why a key event log refused a submitted event.

use keri::Rejection;
use selo_bombay::EscrowCause;
use selo_core::{ControllerAid, PreVerifiedEventError};
use selo_verify::VerifyError;

use super::admission::KelEventLimit;

/// Why a key event log committed nothing for a submitted event.
#[derive(Debug, thiserror::Error)]
pub enum KelRejection {
    /// The committed log failed to replay, so nothing more is decided against it.
    #[error("the committed key event log failed to replay")]
    LogCorrupted,
    /// The submitted bytes are not one signed key event.
    #[error("submitted bytes are not one signed key event: {0}")]
    Frame(#[source] VerifyError),
    /// The event's coordinate or delegator cannot belong to a key event log.
    #[error("submitted event cannot belong to a key event log: {0}")]
    Inadmissible(#[source] PreVerifiedEventError),
    /// The event belongs to another identifier's log.
    #[error("submitted event belongs to the log of {named}")]
    OtherSubject {
        /// The identifier the event names.
        named: ControllerAid,
    },
    /// The event fails validation against the committed log and no later evidence cures it.
    #[error("key event refused: {0}")]
    Refused(#[source] Rejection),
    /// The event may become valid once missing evidence arrives.
    #[error("key event held until {cause:?} is resolved: {awaited}")]
    AwaitingEvidence {
        /// What the event is waiting on.
        cause: EscrowCause,
        /// The validation failure the missing evidence would cure.
        #[source]
        awaited: Rejection,
    },
    /// The witness set governing the event does not name this witness, and this witness
    /// commits only events that do.
    #[error("this witness is not in the witness set governing the event")]
    NotDesignated,
    /// The log already holds as many events as this witness keeps for one identifier.
    #[error("the log already holds {} events, the most this witness keeps", .limit.events())]
    EventLimitReached {
        /// The limit the log reached.
        limit: KelEventLimit,
    },
}
