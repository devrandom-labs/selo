//! What one witness does with a submitted key event: commit it, sign the receipt, keep it.
//!
//! The steps run in that order and each is its own backend, so a failure names the step it
//! stopped at. Every step is safe to repeat: an event the log holds is proved without being
//! decided again, and a position keeps the first receipt stored for its event. Submitting
//! the event again therefore finishes whatever an earlier submission left undone.
//!
//! An event the log holds back for missing evidence is parked in the escrow under the
//! identifier whose next commit may bring that evidence.

mod wire;

use std::convert::Infallible;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Never, OwnedItem};
use selo_bombay::{EscrowCause, WitnessAck};
use selo_core::{CesrFrame, ControllerAid, EventSaid, PreVerifiedEventError, SequenceNo};

use crate::backend_call::asked;
use crate::escrow_store::{EscrowParkRefusal, EscrowSlot, ParkEvent, ParkedEvent};
use crate::kel_commit_gate::{
    CommitKelEvent, CommittedKelProof, KelCommitRefusal, KelCommitUncertainty,
};
use crate::kel_entity::{KelRejection, parse_key_event};
use crate::receipt_store::{
    PlaceReceipt, ReceiptCoordinate, ReceiptPlacement, ReceiptPlacementRefusal,
    ReceiptSupersession, ReceiptSupersessionRefusal, SupersedeReceipt,
};
use crate::store_fault::StoreFault;
use crate::store_instant::StoreInstant;
use crate::witness_signer::{SignWitnessReceipt, SignedWitnessReceipt, WitnessSigningRefusal};

/// Tells one submission from the others its submitter has in flight.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct WitnessTicket(u64);

impl WitnessTicket {
    /// The ticket numbered `number`.
    #[must_use]
    pub const fn new(number: u64) -> Self {
        Self(number)
    }

    /// The ticket's number.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0
    }
}

/// Witness the key event `frame` carries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WitnessKelEvent {
    /// The submission this is, handed back with its answer.
    pub ticket: WitnessTicket,
    /// The event with its controller signatures and any witness receipts.
    pub frame: CesrFrame,
    /// When the event was submitted. An event that gets parked is parked at this time.
    pub received_at: StoreInstant,
}

/// What the witness did with a submitted event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WitnessedKelEvent {
    /// The submission this answers.
    pub ticket: WitnessTicket,
    /// The event is committed and receipted, or parked.
    pub ack: WitnessAck,
}

/// Why an event was neither receipted nor parked, by the step that refused.
#[derive(Debug, thiserror::Error)]
pub enum WitnessingRefusal {
    /// The event was not committed.
    #[error("the event was not committed")]
    Commit(#[source] KelCommitRefusal),
    /// The event is committed, and its receipt was not signed.
    #[error("the event is committed, and its receipt was not signed")]
    Signing(#[source] WitnessSigningRefusal),
    /// The event is committed and its receipt signed, and the receipt was not kept.
    #[error("the event is committed and its receipt signed, and the receipt was not kept")]
    Receipt(#[source] ReceiptPlacementRefusal),
    /// The event is committed over the one it superseded, and the superseded event's
    /// receipt was not replaced.
    #[error("the superseded event's receipt was not replaced")]
    Supersession(#[source] ReceiptSupersessionRefusal),
    /// The event waits on evidence, and was not parked.
    #[error("the event waits on evidence, and was not parked")]
    Escrow(#[source] EscrowParkRefusal),
}

/// Why the witness cannot say what became of an event. Submitting the event again is safe.
#[derive(Debug, thiserror::Error)]
pub enum WitnessingUncertainty {
    /// The event may be committed.
    #[error("the event may be committed")]
    Commit(#[source] KelCommitUncertainty),
    /// The event is committed, and its receipt may be kept.
    #[error("the event is committed, and its receipt may be kept")]
    Receipt(#[source] StoreFault),
    /// The event waits on evidence, and may be parked.
    #[error("the event waits on evidence, and may be parked")]
    Escrow(#[source] StoreFault),
}

impl OwnedItem for WitnessKelEvent {
    type Accepted = WitnessedKelEvent;
    type Rejection = WitnessingRefusal;
    type Prerequisite = Never;
}

/// The backends one witness receipts with.
///
/// Witnessing one event runs as one future of 18 KiB, measured on aarch64 with the pinned
/// toolchain, and the actor that asks for it keeps one for every submission in flight.
#[derive(Clone, Debug)]
pub struct WitnessReceipting<Gate, Signer, Receipts, Escrow> {
    /// Commits events to the witness's hosted logs.
    pub gate: Gate,
    /// Signs the witness's receipts.
    pub signer: Signer,
    /// Keeps the witness's receipts.
    pub receipts: Receipts,
    /// Parks the events the logs hold back.
    pub escrow: Escrow,
}

impl<Gate, Signer, Receipts, Escrow> Service<WitnessKelEvent, WitnessingUncertainty>
    for WitnessReceipting<Gate, Signer, Receipts, Escrow>
where
    Gate: Service<CommitKelEvent, KelCommitUncertainty> + Clone + 'static,
    Signer: Service<SignWitnessReceipt, Infallible> + Clone + 'static,
    Receipts:
        Service<PlaceReceipt, StoreFault> + Service<SupersedeReceipt, StoreFault> + Clone + 'static,
    Escrow: Service<ParkEvent, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut witness: Self,
        operation: WitnessKelEvent,
    ) -> Outcome<WitnessKelEvent, WitnessingUncertainty> {
        match witness.witnessed(&operation).await {
            Ok(ack) => Outcome::Completed(WitnessedKelEvent {
                ticket: operation.ticket,
                ack,
            }),
            Err(Unsettled::Refused(reason)) => Outcome::Rejected {
                operation,
                reason: *reason,
            },
            Err(Unsettled::Uncertain(reason)) => Outcome::Uncertain {
                operation,
                reason: *reason,
            },
        }
    }
}

/// Why a submission settled without an answer for its submitter.
///
/// Both are boxed: they are larger than every answer, and only a failed submission pays
/// for the allocation.
enum Unsettled {
    Refused(Box<WitnessingRefusal>),
    Uncertain(Box<WitnessingUncertainty>),
}

fn refused(reason: WitnessingRefusal) -> Unsettled {
    Unsettled::Refused(Box::new(reason))
}

fn uncertain(reason: WitnessingUncertainty) -> Unsettled {
    Unsettled::Uncertain(Box::new(reason))
}

/// The position and digest of the key event `frame` carries, in the log it names.
fn coordinate_named_by(frame: &CesrFrame) -> Result<ReceiptCoordinate, KelRejection> {
    let event = parse_key_event(frame).map_err(KelRejection::Frame)?;
    let subject = ControllerAid::new(event.subject_aid().clone())
        .map_err(|fault| KelRejection::Inadmissible(PreVerifiedEventError::Subject(fault)))?;
    Ok(ReceiptCoordinate {
        subject,
        sn: SequenceNo::from(event.sequence_no()),
        event_said: EventSaid::new(event.event_said().clone()),
    })
}

/// An event the log holds back, and what it waits on.
struct HeldBack {
    cause: EscrowCause,
    released_by: ControllerAid,
}

/// What committing an event came to, short of a failure.
enum Committing {
    Committed(CommittedKelProof),
    HeldBack(HeldBack),
}

impl<Gate, Signer, Receipts, Escrow> WitnessReceipting<Gate, Signer, Receipts, Escrow>
where
    Gate: Service<CommitKelEvent, KelCommitUncertainty>,
    Signer: Service<SignWitnessReceipt, Infallible>,
    Receipts: Service<PlaceReceipt, StoreFault> + Service<SupersedeReceipt, StoreFault>,
    Escrow: Service<ParkEvent, StoreFault>,
{
    async fn witnessed(&mut self, submitted: &WitnessKelEvent) -> Result<WitnessAck, Unsettled> {
        let named = coordinate_named_by(&submitted.frame).map_err(|rejection| {
            refused(WitnessingRefusal::Commit(KelCommitRefusal::Rejected(
                rejection,
            )))
        })?;
        match self.commit(&named.subject, &submitted.frame).await? {
            Committing::Committed(proof) => {
                let signed = self.sign(proof).await?;
                let receipt = self.keep(signed, &submitted.frame).await?;
                Ok(WitnessAck::Receipted { receipt })
            }
            Committing::HeldBack(held) => {
                let cause = held.cause;
                self.park(held, named, submitted).await?;
                Ok(WitnessAck::Escrowed { cause })
            }
        }
    }

    async fn commit(
        &mut self,
        subject: &ControllerAid,
        frame: &CesrFrame,
    ) -> Result<Committing, Unsettled> {
        let commit = CommitKelEvent {
            subject: subject.clone(),
            frame: frame.clone(),
        };
        match asked(&mut self.gate, commit).await {
            Outcome::Completed(proof) => Ok(Committing::Committed(proof)),
            Outcome::Rejected {
                reason:
                    KelCommitRefusal::AwaitingEvidence {
                        cause, released_by, ..
                    },
                ..
            } => Ok(Committing::HeldBack(HeldBack { cause, released_by })),
            Outcome::Rejected { reason, .. } => Err(refused(WitnessingRefusal::Commit(reason))),
            Outcome::Uncertain { reason, .. } => {
                Err(uncertain(WitnessingUncertainty::Commit(reason)))
            }
        }
    }

    async fn sign(&mut self, proof: CommittedKelProof) -> Result<SignedWitnessReceipt, Unsettled> {
        match asked(&mut self.signer, SignWitnessReceipt { proof }).await {
            Outcome::Completed(signed) => Ok(signed),
            Outcome::Rejected { reason, .. } => Err(refused(WitnessingRefusal::Signing(reason))),
            Outcome::Uncertain { reason, .. } => match reason {},
        }
    }

    /// Keep `signed` as the receipt of its event, and answer with the receipt the position
    /// holds for that event: the one kept first.
    async fn keep(
        &mut self,
        signed: SignedWitnessReceipt,
        frame: &CesrFrame,
    ) -> Result<CesrFrame, Unsettled> {
        let placement = PlaceReceipt {
            coordinate: signed.coordinate,
            branch_generation: signed.branch_generation,
            observed_log_generation: signed.observed_log_generation,
            receipt: signed.receipt.clone(),
        };
        match asked(&mut self.receipts, placement).await {
            Outcome::Completed(ReceiptPlacement::Stored) => Ok(signed.receipt),
            Outcome::Completed(ReceiptPlacement::AlreadyStored { receipt }) => Ok(receipt),
            Outcome::Rejected {
                operation,
                reason: ReceiptPlacementRefusal::OtherEventRecorded { recorded },
            } => self.supersede(operation, recorded, frame).await,
            Outcome::Rejected {
                operation,
                reason: reason @ ReceiptPlacementRefusal::StaleBranchGeneration { .. },
            } => {
                // The log advanced to a newer supersession branch while this receipt was in
                // flight: re-check the log. If this event was superseded/truncated, `commit`
                // returns the authoritative refusal; if this event is still live (recovery
                // happened at a higher sn), retry once with its own record generation and the
                // log's fresh observed generation fence.
                let Committing::Committed(still_held) =
                    self.commit(&operation.coordinate.subject, frame).await?
                else {
                    return Err(refused(WitnessingRefusal::Receipt(reason)));
                };
                let retry = PlaceReceipt {
                    branch_generation: still_held.branch_generation(),
                    observed_log_generation: still_held.log_branch_generation(),
                    ..operation
                };
                match asked(&mut self.receipts, retry).await {
                    Outcome::Completed(ReceiptPlacement::Stored) => Ok(signed.receipt),
                    Outcome::Completed(ReceiptPlacement::AlreadyStored { receipt }) => Ok(receipt),
                    Outcome::Rejected {
                        operation,
                        reason: ReceiptPlacementRefusal::OtherEventRecorded { recorded },
                    } => self.supersede(operation, recorded, frame).await,
                    Outcome::Rejected { reason, .. } => {
                        Err(refused(WitnessingRefusal::Receipt(reason)))
                    }
                    Outcome::Uncertain { reason, .. } => {
                        Err(uncertain(WitnessingUncertainty::Receipt(reason)))
                    }
                }
            }
            Outcome::Rejected { reason, .. } => Err(refused(WitnessingRefusal::Receipt(reason))),
            Outcome::Uncertain { reason, .. } => {
                Err(uncertain(WitnessingUncertainty::Receipt(reason)))
            }
        }
    }

    /// Replace the receipt of the event `recorded` with the one `placement` carries.
    ///
    /// The position holds another event's receipt, so one of the two events superseded the
    /// other in the log. The log is asked again which one it holds: the event was proved
    /// committed before its receipt was signed, and a recovery may have superseded it since.
    async fn supersede(
        &mut self,
        placement: PlaceReceipt,
        recorded: EventSaid,
        frame: &CesrFrame,
    ) -> Result<CesrFrame, Unsettled> {
        let Committing::Committed(still_held) =
            self.commit(&placement.coordinate.subject, frame).await?
        else {
            return Err(refused(WitnessingRefusal::Receipt(
                ReceiptPlacementRefusal::OtherEventRecorded { recorded },
            )));
        };
        let supersession = SupersedeReceipt {
            coordinate: placement.coordinate,
            branch_generation: still_held.branch_generation(),
            superseded: recorded,
            receipt: placement.receipt.clone(),
        };
        match asked(&mut self.receipts, supersession).await {
            Outcome::Completed(ReceiptSupersession::Superseded) => Ok(placement.receipt),
            Outcome::Completed(ReceiptSupersession::AlreadySuperseding { receipt }) => Ok(receipt),
            Outcome::Rejected { reason, .. } => {
                Err(refused(WitnessingRefusal::Supersession(reason)))
            }
            Outcome::Uncertain { reason, .. } => {
                Err(uncertain(WitnessingUncertainty::Receipt(reason)))
            }
        }
    }

    async fn park(
        &mut self,
        held: HeldBack,
        named: ReceiptCoordinate,
        submitted: &WitnessKelEvent,
    ) -> Result<(), Unsettled> {
        let parking = ParkEvent {
            event: ParkedEvent {
                slot: EscrowSlot {
                    awaited: held.released_by,
                    sn: named.sn,
                    event_said: named.event_said,
                },
                cause: held.cause,
                frame: submitted.frame.clone(),
            },
            parked_at: submitted.received_at,
        };
        match asked(&mut self.escrow, parking).await {
            Outcome::Completed(_parked) => Ok(()),
            Outcome::Rejected { reason, .. } => Err(refused(WitnessingRefusal::Escrow(reason))),
            Outcome::Uncertain { reason, .. } => {
                Err(uncertain(WitnessingUncertainty::Escrow(reason)))
            }
        }
    }
}
