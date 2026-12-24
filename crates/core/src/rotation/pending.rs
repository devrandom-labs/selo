//! The validated rotation ticket persisted between the two phases of a rotation, and the
//! record of a finalized one.

use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Number;
use keri::Authority;
use keri_events::{KeriEvent, RotationEvent, Seal};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::{RotationCommandId, RotationKind};
use crate::CesrFrame;
use crate::custody::{PromotionReceipt, PromotionTicket};
use crate::error::FrameValidationError;
use crate::event_framing::parse_single_event_message;
use crate::identifiers::{ControllerAid, EventSaid, SequenceNo};

/// Validated crash-safe 2-phase rotation ticket persisted before device key promotion (HLD §3.1).
///
/// Serializes strictly as `{ command_id, rotation_frame, promotion_ticket }` and re-validates
/// canonical CESR framing, `BLAKE3-512` pre-rotation commitments, and controller signatures
/// on deserialization so corrupted or tampered storage cannot diverge metadata from bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingRotation {
    command_id: RotationCommandId,
    aid: ControllerAid,
    rotation_said: EventSaid,
    prior_said: EventSaid,
    next_sn: SequenceNo,
    kind: RotationKind,
    rotation_frame: CesrFrame,
    promotion_ticket: PromotionTicket,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingRotationWire {
    command_id: RotationCommandId,
    rotation_frame: CesrFrame,
    promotion_ticket: PromotionTicket,
}

impl PendingRotation {
    /// Validate a canonical signed `rot` or `drt` frame and bind it to `command_id` and
    /// `promotion_ticket`.
    ///
    /// Verifies canonical framing, `BLAKE3-512` pre-rotation commitments, and controller
    /// signatures against the rotation's declared `k` and `kt`.
    ///
    /// # Errors
    /// Returns [`FrameValidationError`] if the frame is not a valid authenticated `rot`/`drt`
    /// with non-empty `BLAKE3-512` pre-rotation commitments.
    pub fn new(
        command_id: RotationCommandId,
        rotation_frame: CesrFrame,
        promotion_ticket: PromotionTicket,
    ) -> Result<Self, FrameValidationError> {
        let message = parse_single_event_message(rotation_frame.as_bytes())?;
        let parsed = extract_rotation(message.event())?;
        let next_sn = SequenceNo::from(parsed.event.sn());
        if next_sn == SequenceNo::ZERO {
            return Err(FrameValidationError::ZeroRotationSequence);
        }
        let Ok(aid) = ControllerAid::new(parsed.event.prefix().clone().into_static()) else {
            return Err(FrameValidationError::NonTransferableRotation);
        };
        if parsed
            .event
            .keys()
            .iter()
            .any(|vk| !vk.as_matter().code().is_transferable())
        {
            return Err(FrameValidationError::NonTransferableRotation);
        }
        validate_rotation_next_keys(parsed.event)?;
        Authority::new(parsed.event.keys(), parsed.event.threshold())
            .verify(message.body(), message.sigs())
            .map_err(|source| FrameValidationError::UnauthenticatedRotation { source })?;

        Ok(Self {
            command_id,
            aid,
            rotation_said: EventSaid::new(parsed.event.said().clone().into_static()),
            prior_said: EventSaid::new(parsed.event.prior_event_said().clone().into_static()),
            next_sn,
            kind: parsed.kind,
            rotation_frame,
            promotion_ticket,
        })
    }

    /// Stable rotation idempotency key.
    #[must_use]
    pub const fn command_id(&self) -> RotationCommandId {
        self.command_id
    }

    /// Identifier (`i`) whose key event log this rotation extends.
    #[must_use]
    pub const fn aid(&self) -> &ControllerAid {
        &self.aid
    }

    /// Canonical rotation event SAID (`d`).
    ///
    /// ```compile_fail,E0308
    /// use selo_core::{CommandSaid, PendingRotation};
    /// fn requires_command(_: &CommandSaid) {}
    /// fn misuse(pending: &PendingRotation) {
    ///     requires_command(pending.rotation_said());
    /// }
    /// ```
    #[must_use]
    pub const fn rotation_said(&self) -> &EventSaid {
        &self.rotation_said
    }

    /// Predecessor event SAID (`p`).
    #[must_use]
    pub const fn prior_said(&self) -> &EventSaid {
        &self.prior_said
    }

    /// Sequence number (`s`) of this rotation.
    #[must_use]
    pub const fn next_sn(&self) -> SequenceNo {
        self.next_sn
    }

    /// Whether this pending rotation is direct (`rot`) or delegated (`drt`).
    #[must_use]
    pub const fn kind(&self) -> RotationKind {
        self.kind
    }

    /// Exact canonical signed `rot` or `drt` CESR wire frame.
    #[must_use]
    pub const fn rotation_frame(&self) -> &CesrFrame {
        &self.rotation_frame
    }

    /// Opaque bounded device-scoped promotion ticket (never raw key material).
    #[must_use]
    pub const fn promotion_ticket(&self) -> &PromotionTicket {
        &self.promotion_ticket
    }

    /// Event seal (`Seal::Event { i, s, d }`) that a delegator anchors to authorize a `drt`.
    #[must_use]
    pub fn anchor_seal(&self) -> Seal<'static> {
        Seal::Event {
            i: self.aid.as_identifier().clone(),
            s: Number::from(self.next_sn),
            d: self.rotation_said.as_said().clone(),
        }
    }
}

impl Serialize for PendingRotation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = PendingRotationWire {
            command_id: self.command_id,
            rotation_frame: self.rotation_frame.clone(),
            promotion_ticket: self.promotion_ticket.clone(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PendingRotation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = PendingRotationWire::deserialize(deserializer)?;
        Self::new(wire.command_id, wire.rotation_frame, wire.promotion_ticket)
            .map_err(de::Error::custom)
    }
}

struct ParsedRotation<'a> {
    kind: RotationKind,
    event: &'a RotationEvent<'a>,
}

fn extract_rotation<'a>(
    event: &'a KeriEvent<'a>,
) -> Result<ParsedRotation<'a>, FrameValidationError> {
    match event {
        KeriEvent::Rotation(rot) => Ok(ParsedRotation {
            kind: RotationKind::Direct,
            event: rot,
        }),
        KeriEvent::DelegatedRotation(drt) => Ok(ParsedRotation {
            kind: RotationKind::Delegated,
            event: drt.rotation(),
        }),
        _ => Err(FrameValidationError::WrongEventKind),
    }
}

fn validate_rotation_next_keys(rotation: &RotationEvent<'_>) -> Result<(), FrameValidationError> {
    if rotation.next_keys().is_empty() {
        return Err(FrameValidationError::MissingPreRotationCommitments);
    }
    if rotation
        .next_keys()
        .iter()
        .any(|digest| *digest.as_matter().code() != DigestCode::Blake3_512)
    {
        return Err(FrameValidationError::WeakPreRotationDigest);
    }
    Ok(())
}

/// Authoritative confirmation returned when a prepared rotation finishes Phase 2 promotion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalizedRotation {
    /// Stable rotation command identifier.
    pub command_id: RotationCommandId,
    /// Identifier (`i`) whose key generation was promoted.
    pub aid: ControllerAid,
    /// Committed rotation event SAID (`d`).
    pub rotation_said: EventSaid,
    /// Sequence number at which the rotation committed in the KEL.
    pub committed_sn: SequenceNo,
    /// Active key generation after promotion.
    pub active_generation: u64,
    /// Whether this call performed fresh promotion or replayed an already-promoted ack.
    pub receipt: PromotionReceipt,
}
