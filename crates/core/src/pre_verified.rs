//! One parsed key-event frame bound to its role-branded coordinate before
//! signature verification.

use keri_codec::ParsedCesrFrame;
use keri_events::{Identifier, KeriEvent};

use crate::frame::HIGH_ASSURANCE_MAX_FRAME_BYTES;
use crate::identifiers::{ControllerAid, EventSaid, RoleIdentifierError, SequenceNo};

/// Failure admitting a parsed frame for verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PreVerifiedEventError {
    /// The frame is larger than the high-assurance mesh carries.
    #[error("event frame of {len} bytes exceeds {HIGH_ASSURANCE_MAX_FRAME_BYTES} bytes")]
    Oversize {
        /// Length of the refused frame.
        len: usize,
    },
    /// The frame carries no controller signature to verify.
    #[error("event frame carries no controller signature")]
    Unsigned,
    /// An inception sits at a sequence number other than zero.
    #[error("an inception must sit at sequence number zero")]
    InceptionNotAtZero,
    /// A rotation or interaction sits at sequence number zero.
    #[error("only an inception may sit at sequence number zero")]
    SuccessorAtZero,
    /// A delegated inception's subject is not self-addressing.
    #[error("a delegated inception's subject must be self-addressing")]
    DelegatedSubjectNotSelfAddressing,
    /// The event's subject cannot hold a key event log.
    #[error("event subject is not a controller identifier: {0}")]
    Subject(#[source] RoleIdentifierError),
    /// The delegator a delegated inception names cannot hold a key event log.
    #[error("named delegator is not a controller identifier: {0}")]
    NamedDelegator(#[source] RoleIdentifierError),
    /// A delegator was supplied for a non-delegated inception or rotation.
    #[error("a non-delegated inception or rotation has no delegator")]
    DelegatorOnNonDelegatedEvent,
    /// A delegated rotation was admitted without its delegator.
    #[error("a delegated rotation requires its delegator")]
    DelegatedRotationWithoutDelegator,
    /// The supplied delegator differs from the one the delegated inception names.
    #[error("supplied delegator differs from the delegator the event names")]
    DelegatorMismatch,
    /// The event's subject was named as its own delegator.
    #[error("an identifier cannot be its own delegator")]
    SelfDelegation,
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
    /// the delegator for a delegated rotation and for an interaction of a
    /// delegated identifier, and must agree with a delegated inception when
    /// both are present. A non-delegated inception or rotation has none.
    ///
    /// # Errors
    /// - [`PreVerifiedEventError::Oversize`] if the frame exceeds
    ///   [`HIGH_ASSURANCE_MAX_FRAME_BYTES`], whatever policy parsed it.
    /// - [`PreVerifiedEventError::Unsigned`] if it carries no controller
    ///   signature.
    /// - [`PreVerifiedEventError::InceptionNotAtZero`] or
    ///   [`PreVerifiedEventError::SuccessorAtZero`] if the sequence number is
    ///   zero for anything but an inception, or non-zero for an inception.
    /// - [`PreVerifiedEventError::Subject`] or
    ///   [`PreVerifiedEventError::NamedDelegator`] if the subject or the
    ///   delegator a delegated inception names is not transferable, and
    ///   [`PreVerifiedEventError::DelegatedSubjectNotSelfAddressing`] if a
    ///   delegated inception's subject is a basic prefix.
    /// - [`PreVerifiedEventError::DelegatorOnNonDelegatedEvent`],
    ///   [`PreVerifiedEventError::DelegatedRotationWithoutDelegator`], or
    ///   [`PreVerifiedEventError::DelegatorMismatch`] if `known_delegator`
    ///   contradicts the event.
    /// - [`PreVerifiedEventError::SelfDelegation`] if the delegator is the
    ///   event's own subject.
    pub fn admit(
        frame: ParsedCesrFrame,
        known_delegator: Option<ControllerAid>,
    ) -> Result<Self, PreVerifiedEventError> {
        let len = frame.raw().len();
        if len > HIGH_ASSURANCE_MAX_FRAME_BYTES {
            return Err(PreVerifiedEventError::Oversize { len });
        }
        if frame.controller_sigs().is_empty() {
            return Err(PreVerifiedEventError::Unsigned);
        }
        let sn = SequenceNo::from(frame.sequence_no());
        sequence_fits_event(frame.event(), sn)?;
        let subject = ControllerAid::new(frame.subject_aid().clone())
            .map_err(PreVerifiedEventError::Subject)?;
        let delegator = resolve_delegator(&frame, known_delegator)?;
        if delegator.as_ref() == Some(&subject) {
            return Err(PreVerifiedEventError::SelfDelegation);
        }
        Ok(Self {
            subject,
            event_said: EventSaid::new(frame.event_said().clone()),
            sn,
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

/// Sequence number zero belongs to an inception and to nothing else.
fn sequence_fits_event(event: &KeriEvent<'_>, sn: SequenceNo) -> Result<(), PreVerifiedEventError> {
    let incepts = matches!(
        event,
        KeriEvent::Inception(_) | KeriEvent::DelegatedInception(_)
    );
    match (incepts, sn == SequenceNo::ZERO) {
        (true, false) => Err(PreVerifiedEventError::InceptionNotAtZero),
        (false, true) => Err(PreVerifiedEventError::SuccessorAtZero),
        (true, true) | (false, false) => Ok(()),
    }
}

/// The delegator `frame`'s event has, given the one the caller knows.
fn resolve_delegator(
    frame: &ParsedCesrFrame,
    known: Option<ControllerAid>,
) -> Result<Option<ControllerAid>, PreVerifiedEventError> {
    match (frame.event(), known) {
        (KeriEvent::Inception(_) | KeriEvent::Rotation(_), None) => Ok(None),
        (KeriEvent::Inception(_) | KeriEvent::Rotation(_), Some(_)) => {
            Err(PreVerifiedEventError::DelegatorOnNonDelegatedEvent)
        }
        (KeriEvent::DelegatedInception(dip), known) => {
            delegated_subject_is_self_addressing(frame.subject_aid())?;
            let named = ControllerAid::new(dip.delegator().clone().into_static())
                .map_err(PreVerifiedEventError::NamedDelegator)?;
            match known {
                Some(known) if known != named => Err(PreVerifiedEventError::DelegatorMismatch),
                Some(_) | None => Ok(Some(named)),
            }
        }
        (KeriEvent::DelegatedRotation(_), None) => {
            Err(PreVerifiedEventError::DelegatedRotationWithoutDelegator)
        }
        (KeriEvent::DelegatedRotation(_) | KeriEvent::Interaction(_), known) => Ok(known),
    }
}

/// A delegated identifier is the digest of its own delegated inception.
///
/// `keri_codec` already refuses to parse a delegated inception with a basic
/// prefix; this re-checks the invariant at this crate's own boundary.
const fn delegated_subject_is_self_addressing(
    subject: &Identifier<'_>,
) -> Result<(), PreVerifiedEventError> {
    match subject {
        Identifier::SelfAddressing(_) => Ok(()),
        Identifier::Basic(_) => Err(PreVerifiedEventError::DelegatedSubjectNotSelfAddressing),
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use cesr::core::matter::code::{DigestCode, VerKeyCode};
    use cesr::crypto::{Ed25519, KeyPair, digest};
    use keri_events::{BasicPrefix, Identifier, Said};

    use super::{PreVerifiedEventError, delegated_subject_is_self_addressing};

    #[test]
    fn delegated_subject_must_be_self_addressing() -> Result<(), Box<dyn core::error::Error>> {
        let pair = KeyPair::<Ed25519>::generate()?;
        let basic = Identifier::Basic(BasicPrefix::from_matter(
            pair.verfer(VerKeyCode::Ed25519)?.into_static(),
        ));
        let digestive = Identifier::SelfAddressing(Said::from_matter(digest(
            DigestCode::Blake3_256,
            b"delegated inception",
        )?));

        assert_eq!(
            delegated_subject_is_self_addressing(&basic),
            Err(PreVerifiedEventError::DelegatedSubjectNotSelfAddressing)
        );
        assert_eq!(delegated_subject_is_self_addressing(&digestive), Ok(()));
        Ok(())
    }
}
