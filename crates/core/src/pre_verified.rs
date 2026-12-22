//! One parsed key-event frame bound to its role-branded coordinate before
//! signature verification.

use keri_codec::ParsedCesrFrame;
use keri_events::KeriEvent;

use crate::identifiers::{ControllerAid, EventSaid, SequenceNo};

/// Failure admitting a parsed frame for verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PreVerifiedEventError {
    /// The event's subject was named as its own delegator.
    #[error("an identifier cannot be its own delegator")]
    SelfDelegation,
    /// The supplied delegator differs from the one the delegated inception names.
    #[error("supplied delegator differs from the delegator the event names")]
    DelegatorMismatch,
}

/// A parsed key-event frame with its subject, SAID, sequence number, and
/// delegator bound under role-branded types.
///
/// Admission checks structure only. Signatures, thresholds, and delegator
/// anchoring are not yet verified.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreVerifiedEvent {
    frame: ParsedCesrFrame,
    subject: ControllerAid,
    event_said: EventSaid,
    sn: SequenceNo,
    delegator: Option<ControllerAid>,
}

impl PreVerifiedEvent {
    /// Bind `frame` to its coordinate and delegator.
    ///
    /// A delegated inception names its delegator; `known_delegator` supplies
    /// the delegator for every other event of a delegated identifier and must
    /// agree with a delegated inception when both are present.
    ///
    /// # Errors
    /// Returns [`PreVerifiedEventError::DelegatorMismatch`] if `known_delegator`
    /// contradicts the event, or [`PreVerifiedEventError::SelfDelegation`] if
    /// the delegator is the event's own subject.
    pub fn admit(
        frame: ParsedCesrFrame,
        known_delegator: Option<ControllerAid>,
    ) -> Result<Self, PreVerifiedEventError> {
        let named = match frame.event() {
            KeriEvent::DelegatedInception(dip) => {
                Some(ControllerAid::new(dip.delegator().clone().into_static()))
            }
            KeriEvent::Inception(_)
            | KeriEvent::Rotation(_)
            | KeriEvent::Interaction(_)
            | KeriEvent::DelegatedRotation(_) => None,
        };
        let delegator = match (named, known_delegator) {
            (Some(named), Some(known)) if named != known => {
                return Err(PreVerifiedEventError::DelegatorMismatch);
            }
            (Some(named), _) => Some(named),
            (None, known) => known,
        };
        let subject = ControllerAid::new(frame.subject_aid().clone());
        if delegator.as_ref() == Some(&subject) {
            return Err(PreVerifiedEventError::SelfDelegation);
        }
        Ok(Self {
            subject,
            event_said: EventSaid::new(frame.event_said().clone()),
            sn: SequenceNo::from(frame.sequence_no()),
            delegator,
            frame,
        })
    }

    /// The parsed frame, sharing its buffer.
    #[must_use]
    pub const fn frame(&self) -> &ParsedCesrFrame {
        &self.frame
    }

    /// The identifier the event belongs to.
    #[must_use]
    pub const fn subject(&self) -> &ControllerAid {
        &self.subject
    }

    /// The event's SAID.
    #[must_use]
    pub const fn event_said(&self) -> &EventSaid {
        &self.event_said
    }

    /// The event's sequence number.
    #[must_use]
    pub const fn sn(&self) -> SequenceNo {
        self.sn
    }

    /// The delegator, when the subject is a delegated identifier.
    #[must_use]
    pub const fn delegator(&self) -> Option<&ControllerAid> {
        self.delegator.as_ref()
    }
}
