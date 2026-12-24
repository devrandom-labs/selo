//! One witness's verified signature, framed as the receipt message of an event.

use std::slice;

use bytes::Bytes;
use cesr::core::primitives::{Cigar, Number, Siger};
use cesr_stream::group::{NonTransReceiptCouples, WitnessIdxSigs};
use keri_codec::Serialize;
use keri_events::Receipt;
use selo_core::{CesrFrame, InfraNodeAid};

use super::ReceiptFramingFault;
use crate::receipt_store::ReceiptCoordinate;

/// A witness's signature over an event, in the form its standing to the event calls for.
pub(super) enum WitnessEndorsement {
    /// Indexed at the witness's place in the witness set governing the event.
    Placed(Siger<'static>),
    /// Unindexed, of a witness the governing witness set does not name.
    Unplaced(Cigar<'static>),
}

/// The receipt message of the event at `coordinate`, carrying `endorsement` by `witness`.
///
/// A placed signature travels as an indexed witness signature, which names the witness by
/// its place alone. An unplaced one travels as a couple that names the witness beside it.
pub(super) fn receipt_frame(
    coordinate: &ReceiptCoordinate,
    witness: &InfraNodeAid,
    endorsement: &WitnessEndorsement,
) -> Result<CesrFrame, ReceiptFramingFault> {
    let body = Receipt::new(
        coordinate.subject.as_identifier().clone(),
        Number::new(coordinate.sn.value()),
        coordinate.event_said.as_said().clone(),
    )
    .serialize()?;
    let message = match endorsement {
        WitnessEndorsement::Placed(signature) => {
            let indexed = WitnessIdxSigs::from_indexed_signatures(slice::from_ref(signature))?;
            body.frame_v1(None, Some(&indexed), None)?
        }
        WitnessEndorsement::Unplaced(signature) => {
            let couple = (
                witness.as_basic_prefix().as_matter().clone(),
                signature.clone(),
            );
            let couples = NonTransReceiptCouples::from_couples(slice::from_ref(&couple))?;
            body.frame_v1(None, None, Some(&couples))?
        }
    };
    Ok(CesrFrame::new(Bytes::from(message))?)
}
