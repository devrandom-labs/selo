//! The in-memory receipt backend: one actor owns the table, and the store asks it.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::ops::Bound;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Actions, BehaviorActed, InterpreterRequests};
use bombay::{Answer, CallReply, EndpointRef};
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};

use super::{
    PlaceReceipt, ReadReceipt, ReadReceiptRange, ReceiptCoordinate, ReceiptLookup,
    ReceiptPlacement, ReceiptPlacementRefusal, ReceiptRange, ReceiptSupersession,
    ReceiptSupersessionRefusal, RecordedReceipt, SupersedeReceipt,
};
use crate::in_memory_table::{TableVerdict, settle_on_table};
use crate::store_fault::StoreFault;

/// A position of one controller's KEL. Positions order by controller, then by sequence
/// number, so one KEL's positions are contiguous and ascending.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ReceiptPosition {
    subject: ControllerAid,
    sn: SequenceNo,
}

impl ReceiptPosition {
    fn of(coordinate: &ReceiptCoordinate) -> Self {
        Self {
            subject: coordinate.subject.clone(),
            sn: coordinate.sn,
        }
    }

    /// The last position a KEL of `subject` can have.
    fn last_of(subject: &ControllerAid) -> Self {
        Self {
            subject: subject.clone(),
            sn: SequenceNo::new(u128::MAX),
        }
    }
}

/// The receipt a position holds, and the event it covers.
#[derive(Clone, Debug)]
struct LiveReceipt {
    branch_generation: u64,
    event_said: EventSaid,
    receipt: CesrFrame,
}

impl LiveReceipt {
    fn of(coordinate: &ReceiptCoordinate, branch_generation: u64, receipt: &CesrFrame) -> Self {
        Self {
            branch_generation,
            event_said: coordinate.event_said.clone(),
            receipt: receipt.clone(),
        }
    }
}

/// The receipts of one witness, held in the memory of the actor that runs this table.
#[derive(Debug, Default)]
pub struct InMemoryReceiptTable {
    generations: BTreeMap<ControllerAid, u64>,
    receipts: BTreeMap<ReceiptPosition, LiveReceipt>,
}

impl InMemoryReceiptTable {
    fn place(&mut self, placement: &PlaceReceipt) -> TableVerdict<PlaceReceipt> {
        let covered = &placement.coordinate;
        let current = self.generations.get(&covered.subject).copied().unwrap_or(0);
        if placement.observed_log_generation < current {
            return Err(ReceiptPlacementRefusal::StaleBranchGeneration {
                current,
                offered: placement.observed_log_generation,
            });
        }
        let outcome = match self.receipts.entry(ReceiptPosition::of(covered)) {
            Entry::Vacant(empty) => {
                empty.insert(LiveReceipt::of(
                    covered,
                    placement.branch_generation,
                    &placement.receipt,
                ));
                Ok(ReceiptPlacement::Stored)
            }
            Entry::Occupied(held) if held.get().event_said == covered.event_said => {
                Ok(ReceiptPlacement::AlreadyStored {
                    receipt: held.get().receipt.clone(),
                })
            }
            Entry::Occupied(held) => Err(ReceiptPlacementRefusal::OtherEventRecorded {
                recorded: held.get().event_said.clone(),
            }),
        };
        if outcome.is_ok() {
            if placement.branch_generation > current {
                self.generations
                    .insert(covered.subject.clone(), placement.branch_generation);
            }
            if placement.branch_generation > 0 {
                self.discard_older_after(
                    &ReceiptPosition::of(covered),
                    placement.branch_generation,
                );
            }
        }
        outcome
    }

    fn supersede(&mut self, supersession: &SupersedeReceipt) -> TableVerdict<SupersedeReceipt> {
        let superseding = &supersession.coordinate;
        let current = self
            .generations
            .get(&superseding.subject)
            .copied()
            .unwrap_or(0);
        let position = ReceiptPosition::of(superseding);
        let Some(held) = self.receipts.get_mut(&position) else {
            return Err(ReceiptSupersessionRefusal::NothingRecorded);
        };
        if held.event_said == superseding.event_said {
            return Ok(ReceiptSupersession::AlreadySuperseding {
                receipt: held.receipt.clone(),
            });
        }
        if held.event_said != supersession.superseded {
            return Err(ReceiptSupersessionRefusal::OtherEventRecorded {
                recorded: held.event_said.clone(),
            });
        }
        if supersession.branch_generation <= held.branch_generation {
            return Err(ReceiptSupersessionRefusal::StaleBranchGeneration {
                current: held.branch_generation,
                offered: supersession.branch_generation,
            });
        }
        *held = LiveReceipt::of(
            superseding,
            supersession.branch_generation,
            &supersession.receipt,
        );
        self.generations.insert(
            superseding.subject.clone(),
            current.max(supersession.branch_generation),
        );
        self.discard_older_after(&position, supersession.branch_generation);
        Ok(ReceiptSupersession::Superseded)
    }

    /// Discard receipts at positions following `position` that belong to a superseded branch
    /// generation (`branch_generation < current_generation`), preserving live receipts already
    /// stored on the superseding branch.
    fn discard_older_after(&mut self, position: &ReceiptPosition, current_generation: u64) {
        let later = (
            Bound::Excluded(position),
            Bound::Included(&ReceiptPosition::last_of(&position.subject)),
        );
        let discarded: Vec<ReceiptPosition> = self
            .receipts
            .range::<ReceiptPosition, _>(later)
            .filter(|(_later_position, live)| live.branch_generation < current_generation)
            .map(|(later_position, _)| later_position.clone())
            .collect();
        for later_position in &discarded {
            self.receipts.remove(later_position);
        }
    }

    fn lookup(&self, read: &ReadReceipt) -> ReceiptLookup {
        let asked = &read.coordinate;
        self.receipts
            .get(&ReceiptPosition::of(asked))
            .map_or(ReceiptLookup::Absent, |held| {
                if held.event_said == asked.event_said {
                    ReceiptLookup::Present {
                        receipt: held.receipt.clone(),
                    }
                } else {
                    ReceiptLookup::OtherEventRecorded {
                        recorded: held.event_said.clone(),
                    }
                }
            })
    }

    fn range(&self, read: &ReadReceiptRange) -> ReceiptRange {
        let first = ReceiptPosition {
            subject: read.subject.clone(),
            sn: read.from_sn,
        };
        let receipts = self
            .receipts
            .range(first..=ReceiptPosition::last_of(&read.subject))
            .take(usize::from(read.limit.get()))
            .map(|(position, held)| RecordedReceipt {
                sn: position.sn,
                event_said: held.event_said.clone(),
                receipt: held.receipt.clone(),
            })
            .collect();
        ReceiptRange { receipts }
    }
}

/// One operation asked of an [`InMemoryReceiptTable`], and where its answer goes.
pub enum ReceiptTableCall {
    /// Place a receipt.
    Place {
        /// The placement asked for.
        placement: PlaceReceipt,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<PlaceReceipt>>,
    },
    /// Supersede a receipt.
    Supersede {
        /// The supersession asked for.
        supersession: SupersedeReceipt,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<SupersedeReceipt>>,
    },
    /// Read one receipt.
    Read {
        /// The read asked for.
        read: ReadReceipt,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<ReadReceipt>>,
    },
    /// Read a range of receipts.
    ReadRange {
        /// The read asked for.
        read: ReadReceiptRange,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<ReadReceiptRange>>,
    },
}

#[bombay::actor(sends = InterpreterRequests<Answer>)]
impl InMemoryReceiptTable {
    fn receive(&mut self, call: ReceiptTableCall) -> BehaviorActed<Self> {
        let answer = match call {
            ReceiptTableCall::Place { placement, reply } => reply.respond(self.place(&placement)),
            ReceiptTableCall::Supersede {
                supersession,
                reply,
            } => reply.respond(self.supersede(&supersession)),
            ReceiptTableCall::Read { read, reply } => reply.respond(Ok(self.lookup(&read))),
            ReceiptTableCall::ReadRange { read, reply } => reply.respond(Ok(self.range(&read))),
        };
        Ok(Actions::send(InterpreterRequests::one(answer)))
    }
}

/// The receipt store whose table lives in one actor's memory.
///
/// It keeps nothing across a restart: it is the reference the durable backends are held to,
/// and the store of a node that is told to forget.
#[derive(Clone, Debug)]
pub struct InMemoryReceiptStore {
    table: EndpointRef<InMemoryReceiptTable>,
}

impl InMemoryReceiptStore {
    /// The store over the table the actor behind `table` owns.
    #[must_use]
    pub const fn new(table: EndpointRef<InMemoryReceiptTable>) -> Self {
        Self { table }
    }
}

impl Service<PlaceReceipt, StoreFault> for InMemoryReceiptStore {
    type Runner = EndpointRef<InMemoryReceiptTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: PlaceReceipt,
    ) -> Outcome<PlaceReceipt, StoreFault> {
        settle_on_table(table, operation, |placement, reply| {
            ReceiptTableCall::Place { placement, reply }
        })
        .await
    }
}

impl Service<SupersedeReceipt, StoreFault> for InMemoryReceiptStore {
    type Runner = EndpointRef<InMemoryReceiptTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: SupersedeReceipt,
    ) -> Outcome<SupersedeReceipt, StoreFault> {
        settle_on_table(table, operation, |supersession, reply| {
            ReceiptTableCall::Supersede {
                supersession,
                reply,
            }
        })
        .await
    }
}

impl Service<ReadReceipt, StoreFault> for InMemoryReceiptStore {
    type Runner = EndpointRef<InMemoryReceiptTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(table: Self::Runner, operation: ReadReceipt) -> Outcome<ReadReceipt, StoreFault> {
        settle_on_table(table, operation, |read, reply| ReceiptTableCall::Read {
            read,
            reply,
        })
        .await
    }
}

impl Service<ReadReceiptRange, StoreFault> for InMemoryReceiptStore {
    type Runner = EndpointRef<InMemoryReceiptTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: ReadReceiptRange,
    ) -> Outcome<ReadReceiptRange, StoreFault> {
        settle_on_table(table, operation, |read, reply| {
            ReceiptTableCall::ReadRange { read, reply }
        })
        .await
    }
}
