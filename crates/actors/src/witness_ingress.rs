//! Where other nodes submit key events to, and read committed ranges from, the witness.

use bombay::prelude::{ActorRef, Answer, ReplyHandle, StopOnShutdown};
use selo_bombay::{KelRangeQuery, WitnessRefusal};
use selo_core::CesrFrame;

use crate::store_instant::{ClockFault, StoreInstant};
use crate::witness_actor::{WitnessActor, WitnessAnswer, WitnessSubmission};
use crate::witness_query::{
    KelEventsScope, KelRangeAnswer, WitnessQueryWorker, WitnessRangeRequest, WitnessReceiptsScope,
};

/// Reads the time a submission arrived.
pub type WitnessClock = fn() -> Result<StoreInstant, ClockFault>;

/// Takes key events and read-only KEL & receipt range queries from other nodes and hands
/// them to the witness.
///
/// Serves the `selo.witness` protocol over `wire = "binary"`:
/// - `submit` is mutating and forwards the submitter's [`ReplyHandle`] to [`WitnessActor`];
/// - `query_kel_range` and `query_receipt_range` take `&self` (`OperationMutability::ReadOnly`),
///   enabling parallel read-only queries across witness pools.
#[derive(Clone, Debug)]
pub struct WitnessIngress {
    witness: ActorRef<StopOnShutdown<WitnessActor>>,
    queries: Option<ActorRef<StopOnShutdown<WitnessQueryWorker<KelEventsScope>>>>,
    receipt_queries: Option<ActorRef<StopOnShutdown<WitnessQueryWorker<WitnessReceiptsScope>>>>,
    clock: WitnessClock,
}

impl WitnessIngress {
    /// The ingress of `witness`, stamping each submission with a reading of `clock`.
    #[must_use]
    pub const fn new(witness: ActorRef<StopOnShutdown<WitnessActor>>, clock: WitnessClock) -> Self {
        Self {
            witness,
            queries: None,
            receipt_queries: None,
            clock,
        }
    }

    /// The ingress of `witness` with read-only KEL range queries served by `queries`.
    #[must_use]
    pub const fn with_queries(
        witness: ActorRef<StopOnShutdown<WitnessActor>>,
        queries: ActorRef<StopOnShutdown<WitnessQueryWorker<KelEventsScope>>>,
        clock: WitnessClock,
    ) -> Self {
        Self {
            witness,
            queries: Some(queries),
            receipt_queries: None,
            clock,
        }
    }

    /// Attach a read-only witness receipt range worker serving [`Self::query_receipt_range`].
    #[must_use]
    pub fn with_receipt_queries(
        mut self,
        receipt_queries: ActorRef<StopOnShutdown<WitnessQueryWorker<WitnessReceiptsScope>>>,
    ) -> Self {
        self.receipt_queries = Some(receipt_queries);
        self
    }
}

#[bombay::actor(remote = "selo.witness", wire = "binary")]
impl WitnessIngress {
    /// Witness the key event `frame` carries.
    pub fn submit(&mut self, frame: CesrFrame, reply: ReplyHandle<WitnessAnswer>) -> Answer {
        match (self.clock)() {
            Ok(received_at) => {
                ActorRef::local(&self.witness).deliver_with_reply(reply, move |reply| {
                    WitnessSubmission {
                        frame,
                        received_at,
                        reply,
                    }
                })
            }
            // The wire tells a submitter only that the witness cannot serve it.
            Err(_unreadable) => reply.stage(Err(WitnessRefusal::Unavailable)),
        }
    }

    /// Read a wire-bounded contiguous range of committed key events for one controller.
    pub fn query_kel_range(
        &self,
        query: KelRangeQuery,
        reply: ReplyHandle<KelRangeAnswer>,
    ) -> Answer {
        match &self.queries {
            Some(queries) => ActorRef::local(queries)
                .deliver_with_reply(reply, move |reply| WitnessRangeRequest { query, reply }),
            None => reply.stage(Err(WitnessRefusal::Unavailable)),
        }
    }

    /// Read a wire-bounded contiguous range of witness-signed receipts for one controller.
    pub fn query_receipt_range(
        &self,
        query: KelRangeQuery,
        reply: ReplyHandle<KelRangeAnswer>,
    ) -> Answer {
        match &self.receipt_queries {
            Some(queries) => ActorRef::local(queries)
                .deliver_with_reply(reply, move |reply| WitnessRangeRequest { query, reply }),
            None => reply.stage(Err(WitnessRefusal::Unavailable)),
        }
    }
}
