//! Why a key event log refused a submitted event.

use keri::{EvidenceError, Rejection};
use selo_bombay::EscrowCause;
use selo_core::{ControllerAid, EventSaid, PreVerifiedEventError, SequenceNo};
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
    /// The controller signed a different event at a sequence number the log already holds,
    /// and no recovery rule orders the two.
    #[error("a different signed event is already committed at sequence number {}", .sn.value())]
    Duplicity {
        /// The contested sequence number.
        sn: SequenceNo,
        /// SAID of the event committed there.
        recorded: EventSaid,
    },
    /// A delegated recovery rotation whose delegator's seal does not outrank the seal of the
    /// rotation already committed at its sequence number.
    #[error("the rotation committed at sequence number {} outranks this recovery", .sn.value())]
    RecoveryOutranked {
        /// The contested sequence number.
        sn: SequenceNo,
        /// SAID of the rotation committed there.
        recorded: EventSaid,
    },
    /// An event contesting a committed sequence number does not carry the controller's
    /// signatures, so it convicts nobody.
    #[error("contesting event is not authenticated by the controller: {0}")]
    Unauthenticated(#[source] VerifyError),
    /// The contesting event and the committed log are not evidence of one contest.
    #[error("contest cannot be judged: {0}")]
    Contest(#[source] EvidenceError),
    /// A committed record no longer parses as the event it was committed as.
    #[error("committed record at sequence number {} is unreadable: {fault}", .sn.value())]
    RecordedFrame {
        /// Sequence number of the unreadable record.
        sn: SequenceNo,
        /// Why its frame does not parse.
        #[source]
        fault: VerifyError,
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
