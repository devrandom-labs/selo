//! What a witness tells a submitter on the wire about an event it did not receipt.

use selo_bombay::WitnessRefusal;

use super::{WitnessingRefusal, WitnessingUncertainty};
use crate::escrow_store::EscrowParkRefusal;
use crate::kel_commit_gate::KelCommitRefusal;
use crate::kel_entity::KelRejection;
use crate::witness_signer::WitnessSigningRefusal;

impl WitnessingRefusal {
    /// The refusal as the submitter is told it.
    ///
    /// A committed event whose receipt was not signed or kept is told as unavailable:
    /// submitting it again finishes the receipt. An event too large for the witness's key
    /// custody is told as invalid instead, because submitting it again cannot help.
    #[must_use]
    pub fn to_wire(&self) -> WitnessRefusal {
        match self {
            Self::Commit(KelCommitRefusal::Rejected(rejection)) => rejection_on_the_wire(rejection),
            Self::Escrow(
                EscrowParkRefusal::ControllerQuotaExceeded { .. }
                | EscrowParkRefusal::EscrowFull { .. },
            ) => WitnessRefusal::QuotaExceeded,
            Self::Signing(WitnessSigningRefusal::PayloadTooLarge { .. }) => {
                WitnessRefusal::InvalidEvent
            }
            Self::Commit(
                KelCommitRefusal::AwaitingEvidence { .. }
                | KelCommitRefusal::DelegatorLog(_)
                | KelCommitRefusal::Busy
                | KelCommitRefusal::Unavailable(_),
            )
            | Self::Signing(_)
            | Self::Receipt(_)
            | Self::Supersession(_)
            | Self::Escrow(EscrowParkRefusal::Unavailable(_)) => WitnessRefusal::Unavailable,
        }
    }
}

/// What the log's `rejection` of an event tells its submitter.
fn rejection_on_the_wire(rejection: &KelRejection) -> WitnessRefusal {
    match rejection {
        KelRejection::Duplicity { recorded, .. }
        | KelRejection::RecoveryOutranked { recorded, .. } => WitnessRefusal::Duplicitous {
            recorded: recorded.clone(),
        },
        KelRejection::Frame(_)
        | KelRejection::Inadmissible(_)
        | KelRejection::OtherSubject { .. }
        | KelRejection::Refused(_)
        | KelRejection::Unauthenticated(_)
        | KelRejection::Contest(_) => WitnessRefusal::InvalidEvent,
        // This witness keeps no log for an identifier whose events do not name it.
        KelRejection::NotDesignated => WitnessRefusal::UnknownSubject,
        KelRejection::EventLimitReached { .. } => WitnessRefusal::QuotaExceeded,
        KelRejection::LogCorrupted
        | KelRejection::RecordedFrame { .. }
        | KelRejection::AwaitingEvidence { .. } => WitnessRefusal::Unavailable,
    }
}

impl WitnessingUncertainty {
    /// The uncertainty as the submitter is told it.
    ///
    /// An event that may be committed, or is committed with a receipt that may be kept, is
    /// told as an uncertain commit. An event that is not committed and may be parked is told
    /// as unavailable. Submitting the event again is safe in every case.
    #[must_use]
    pub const fn to_wire(&self) -> WitnessRefusal {
        match self {
            Self::Commit(_) | Self::Receipt(_) => WitnessRefusal::CommitUncertain,
            Self::Escrow(_) => WitnessRefusal::Unavailable,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::num::NonZeroU32;

    use keri::Rejection;
    use selo_bombay::{EscrowCause, WitnessRefusal};
    use selo_core::{ControllerAid, EventSaid, SequenceNo};

    use crate::escrow_store::EscrowParkRefusal;
    use crate::kel_commit_gate::KelCommitRefusal;
    use crate::kel_entity::{KelEventLimit, KelRejection};
    use crate::receipt_store::{ReceiptPlacementRefusal, ReceiptSupersessionRefusal};
    use crate::store_fault::StoreFault;
    use crate::witness_receipting::{WitnessingRefusal, WitnessingUncertainty};

    type Failure = Box<dyn std::error::Error>;

    const DIGEST: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn fault() -> StoreFault {
        StoreFault::new(io::Error::other("scripted"))
    }

    fn rejected(rejection: KelRejection) -> WitnessRefusal {
        WitnessingRefusal::Commit(KelCommitRefusal::Rejected(rejection)).to_wire()
    }

    #[test]
    fn event_that_lost_its_position_is_told_which_event_holds_it() -> Result<(), Failure> {
        let recorded = EventSaid::parse(DIGEST)?;
        let sn = SequenceNo::new(3);

        assert_eq!(
            rejected(KelRejection::RecoveryOutranked {
                sn,
                recorded: recorded.clone()
            }),
            WitnessRefusal::Duplicitous { recorded }
        );
        Ok(())
    }

    #[test]
    fn event_of_an_identifier_this_witness_does_not_keep_is_told_as_an_unknown_subject() {
        assert_eq!(
            rejected(KelRejection::NotDesignated),
            WitnessRefusal::UnknownSubject
        );
    }

    #[test]
    fn event_naming_another_identifier_is_told_as_invalid() -> Result<(), Failure> {
        let named = ControllerAid::parse(DIGEST)?;

        assert_eq!(
            rejected(KelRejection::OtherSubject { named }),
            WitnessRefusal::InvalidEvent
        );
        Ok(())
    }

    #[test]
    fn limits_the_submitter_reached_are_told_as_an_exhausted_quota() {
        let limit = NonZeroU32::MIN;

        assert_eq!(
            rejected(KelRejection::EventLimitReached {
                limit: KelEventLimit::new(limit)
            }),
            WitnessRefusal::QuotaExceeded
        );
        assert_eq!(
            WitnessingRefusal::Escrow(EscrowParkRefusal::EscrowFull { limit }).to_wire(),
            WitnessRefusal::QuotaExceeded
        );
    }

    #[test]
    fn failures_of_the_witness_itself_are_told_as_unavailable() -> Result<(), Failure> {
        let held_and_not_parked = KelCommitRefusal::AwaitingEvidence {
            cause: EscrowCause::OutOfOrder,
            released_by: ControllerAid::parse(DIGEST)?,
            awaited: Rejection::OutOfOrder {
                expected: 1,
                actual: 2,
            },
        };
        let told = [
            rejected(KelRejection::LogCorrupted),
            WitnessingRefusal::Commit(held_and_not_parked).to_wire(),
            WitnessingRefusal::Commit(KelCommitRefusal::DelegatorLog(KelRejection::LogCorrupted))
                .to_wire(),
            WitnessingRefusal::Commit(KelCommitRefusal::Busy).to_wire(),
            WitnessingRefusal::Commit(KelCommitRefusal::Unavailable(fault())).to_wire(),
            WitnessingRefusal::Receipt(ReceiptPlacementRefusal::Unavailable(fault())).to_wire(),
            WitnessingRefusal::Supersession(ReceiptSupersessionRefusal::NothingRecorded).to_wire(),
            WitnessingRefusal::Escrow(EscrowParkRefusal::Unavailable(fault())).to_wire(),
            WitnessingUncertainty::Escrow(fault()).to_wire(),
        ];

        assert_eq!(told, [const { WitnessRefusal::Unavailable }; 9]);
        Ok(())
    }

    #[test]
    fn receipt_that_may_be_kept_is_told_as_an_uncertain_commit() {
        assert_eq!(
            WitnessingUncertainty::Receipt(fault()).to_wire(),
            WitnessRefusal::CommitUncertain
        );
    }
}
