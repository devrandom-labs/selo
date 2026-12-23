//! Where other nodes submit key events to the witness.

use bombay::prelude::{ActorRef, Answer, ReplyHandle, StopOnShutdown};
use selo_bombay::WitnessRefusal;
use selo_core::CesrFrame;

use crate::store_instant::{ClockFault, StoreInstant};
use crate::witness_actor::{WitnessActor, WitnessAnswer, WitnessSubmission};

/// Reads the time a submission arrived.
pub type WitnessClock = fn() -> Result<StoreInstant, ClockFault>;

/// Takes key events from other nodes and hands them to the witness.
///
/// Serves the `selo.witness` protocol. A submission is stamped with a reading of the clock
/// and passed on with the submitter's reply, so the ingress takes the next submission while
/// the witness works on this one. A submission the clock cannot stamp is answered
/// [`WitnessRefusal::Unavailable`] and never reaches the witness.
#[derive(Debug)]
pub struct WitnessIngress {
    witness: ActorRef<StopOnShutdown<WitnessActor>>,
    clock: WitnessClock,
}

impl WitnessIngress {
    /// The ingress of `witness`, stamping each submission with a reading of `clock`.
    #[must_use]
    pub const fn new(witness: ActorRef<StopOnShutdown<WitnessActor>>, clock: WitnessClock) -> Self {
        Self { witness, clock }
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
}
