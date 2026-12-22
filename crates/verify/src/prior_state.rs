//! Controller-signature authentication of one owned frame against the accepted
//! key state immediately preceding it, and verified-signature discrimination
//! between controller duplicity and a witness serving an invalid frame.
//!
//! The checks are the controller half of `keri::KeyState::ingest`, in its order:
//! transferability, event kind, succession (`i`, `s`, `p`), authority
//! well-formedness, then signatures (and, for rotations, the opening of the
//! prior next-key commitment). Witness receipts and delegator anchoring are
//! deliberately not required: a controller-signed event is duplicity evidence
//! whether or not any witness receipted it.

use cesr::core::primitives::Siger;
use keri::{
    Authority, Commitment, DelegationError, Establishment, KeyState, KeyStateSnapshot, Rejection,
    SameSnVerdict, StructuralError,
};
use keri_codec::ParsedCesrFrame;
use keri_events::{Identifier, InteractionEvent, KeriEvent, RotationEvent, Said, ThresholdBitmask};

use crate::VerificationPolicy;
use crate::error::VerifyError;
use crate::event_coordinate::EventCoordinate;
use crate::kel::check_sequential_sn;
use crate::signature_budget::SignatureBudget;

/// One owned event frame whose controller signatures verified against the
/// accepted key state immediately preceding it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControllerAuthenticatedFrame {
    coordinate: EventCoordinate,
    frame: ParsedCesrFrame,
}

impl ControllerAuthenticatedFrame {
    /// Canonical `(aid, sn, said)` coordinate of the authenticated event.
    #[must_use]
    pub const fn coordinate(&self) -> &EventCoordinate {
        &self.coordinate
    }

    /// The authenticated frame, sharing the caller's buffer.
    #[must_use]
    pub const fn frame(&self) -> &ParsedCesrFrame {
        &self.frame
    }
}

/// Which of two frames served for one `(aid, sn)` a verdict refers to.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ServedFrameSlot {
    /// The first frame passed to the discrimination.
    First,
    /// The second frame passed to the discrimination.
    Second,
}

/// Outcome of comparing two frames served for the same successor position of
/// one accepted key state.
///
/// Only [`Self::Duplicitous`] convicts the controller, and only after both
/// frames' controller signatures verified. A frame that fails verification
/// convicts the party that served it, never the controller.
#[derive(Debug)]
pub enum SameSnFrameVerdict {
    /// Both frames are the same authenticated event.
    Consistent,
    /// Both frames are authenticated and one is a recovery rotation that
    /// supersedes the other.
    Supersedes {
        /// The frame that supersedes the other.
        superseding: ServedFrameSlot,
    },
    /// Both frames are authenticated, differ, and no recovery rule orders them.
    Duplicitous {
        /// SAID of the first authenticated frame.
        first: Said<'static>,
        /// SAID of the second authenticated frame.
        second: Said<'static>,
    },
    /// Exactly one frame failed controller authentication.
    InvalidFrameServed {
        /// The frame that failed.
        faulty: ServedFrameSlot,
        /// Why it failed.
        cause: Rejection,
    },
    /// Neither frame passed controller authentication.
    BothFramesInvalid {
        /// Why the first frame failed.
        first: Rejection,
        /// Why the second frame failed.
        second: Rejection,
    },
    /// Both frames are authenticated and a delegated rotation is among them.
    /// Whether it stands depends on delegator anchors this judgment does not
    /// hold; judge with `Verifier::verify_same_sn_contest`.
    DelegationEvidenceRequired,
}

pub(crate) fn verify_frame_against_prior_state(
    policy: VerificationPolicy,
    prior: &KeyStateSnapshot,
    frame: &ParsedCesrFrame,
) -> Result<ControllerAuthenticatedFrame, VerifyError> {
    let mut budget = SignatureBudget::new(policy.max_signature_verification_count());
    budget.consume(frame.controller_sigs().len())?;
    authenticate_successor(prior, frame).map_err(VerifyError::Rejected)
}

pub(crate) fn discriminate_served_frames(
    policy: VerificationPolicy,
    prior: &KeyStateSnapshot,
    first: &ParsedCesrFrame,
    second: &ParsedCesrFrame,
) -> Result<SameSnFrameVerdict, VerifyError> {
    // Charged before any verification so an exhausted budget is reported as a
    // verifier limit and never misread as a frame served invalid.
    let mut budget = SignatureBudget::new(policy.max_signature_verification_count());
    budget.consume(first.controller_sigs().len())?;
    budget.consume(second.controller_sigs().len())?;

    match (
        authenticate_successor(prior, first),
        authenticate_successor(prior, second),
    ) {
        (Ok(first), Ok(second)) => judge_authenticated_pair(prior, &first, &second),
        (Ok(_), Err(cause)) => Ok(SameSnFrameVerdict::InvalidFrameServed {
            faulty: ServedFrameSlot::Second,
            cause,
        }),
        (Err(cause), Ok(_)) => Ok(SameSnFrameVerdict::InvalidFrameServed {
            faulty: ServedFrameSlot::First,
            cause,
        }),
        (Err(first), Err(second)) => Ok(SameSnFrameVerdict::BothFramesInvalid { first, second }),
    }
}

fn authenticate_successor(
    prior: &KeyStateSnapshot,
    frame: &ParsedCesrFrame,
) -> Result<ControllerAuthenticatedFrame, Rejection> {
    let state = prior.view();
    if !state.is_transferable() {
        return Err(Rejection::NonTransferableState);
    }
    let (body, sigs) = (frame.body(), frame.controller_sigs());
    match frame.event() {
        KeriEvent::Inception(_) | KeriEvent::DelegatedInception(_) => {
            Err(StructuralError::DuplicateInception.into())
        }
        KeriEvent::Interaction(ixn) => authenticate_interaction(&state, ixn, body, sigs),
        KeriEvent::Rotation(_) if state.delegator().is_some() => {
            Err(DelegationError::PlainRotationOnDelegatedState.into())
        }
        KeriEvent::Rotation(rot) => authenticate_rotation(&state, rot, body, sigs),
        KeriEvent::DelegatedRotation(_) if state.delegator().is_none() => {
            Err(DelegationError::DelegatorUnknown.into())
        }
        KeriEvent::DelegatedRotation(drt) => {
            authenticate_rotation(&state, drt.rotation(), body, sigs)
        }
    }?;
    Ok(ControllerAuthenticatedFrame {
        coordinate: EventCoordinate::from_event(frame.event()),
        frame: frame.clone(),
    })
}

fn authenticate_interaction(
    state: &KeyState<'_>,
    ixn: &InteractionEvent<'_>,
    body: &[u8],
    sigs: &[Siger<'_>],
) -> Result<(), Rejection> {
    if state.is_establishment_only() {
        return Err(StructuralError::InteractionOnEstablishmentOnly.into());
    }
    check_chains_onto(
        state,
        ixn.prefix(),
        ixn.sn().value(),
        ixn.prior_event_said(),
    )?;
    Authority::new(state.keys(), state.threshold())
        .verify(body, sigs)
        .map(|_verified| ())
}

fn authenticate_rotation(
    state: &KeyState<'_>,
    rot: &RotationEvent<'_>,
    body: &[u8],
    sigs: &[Siger<'_>],
) -> Result<(), Rejection> {
    check_chains_onto(
        state,
        rot.prefix(),
        rot.sn().value(),
        rot.prior_event_said(),
    )?;
    let revealed = rot.authority();
    revealed.well_formed()?;
    check_next_commitment_well_formed(rot)?;
    if let Some(declared) = rot.config().iter().find(|held| held.is_inception_only()) {
        return Err(StructuralError::InceptionOnlyTraitInRotation {
            declared: *declared,
        }
        .into());
    }
    Commitment::new(state.next_keys(), state.next_threshold()).verify_opening(&revealed, body, sigs)
}

fn check_next_commitment_well_formed(rot: &RotationEvent<'_>) -> Result<(), Rejection> {
    let committed = rot.next_keys().len();
    ThresholdBitmask::check_capacity(committed)?;
    if committed != 0 {
        rot.next_threshold().check_well_formed(committed)?;
    }
    Ok(())
}

fn check_chains_onto(
    state: &KeyState<'_>,
    prefix: &Identifier<'_>,
    sn: u128,
    prior_said: &Said<'_>,
) -> Result<(), Rejection> {
    if prefix != state.prefix() {
        return Err(StructuralError::IdentifierMismatch.into());
    }
    check_sequential_sn(state.sn().value(), sn)?;
    if prior_said != state.latest_said() {
        return Err(Rejection::PriorDigestMismatch);
    }
    Ok(())
}

/// How one authenticated frame fares when it contests the other, recorded first.
enum ContestStanding {
    Same,
    Supersedes,
    Conflicts,
    NeedsDelegationEvidence,
}

fn judge_authenticated_pair(
    prior: &KeyStateSnapshot,
    first: &ControllerAuthenticatedFrame,
    second: &ControllerAuthenticatedFrame,
) -> Result<SameSnFrameVerdict, VerifyError> {
    let duplicitous = || SameSnFrameVerdict::Duplicitous {
        first: first.coordinate.said().clone(),
        second: second.coordinate.said().clone(),
    };
    let verdict = match contest_standing(prior, first.frame.event(), second.frame.event())? {
        ContestStanding::Same => SameSnFrameVerdict::Consistent,
        ContestStanding::Supersedes => superseding_verdict(prior, second, ServedFrameSlot::Second),
        ContestStanding::NeedsDelegationEvidence => SameSnFrameVerdict::DelegationEvidenceRequired,
        ContestStanding::Conflicts => {
            match contest_standing(prior, second.frame.event(), first.frame.event())? {
                ContestStanding::Supersedes => {
                    superseding_verdict(prior, first, ServedFrameSlot::First)
                }
                ContestStanding::NeedsDelegationEvidence => {
                    SameSnFrameVerdict::DelegationEvidenceRequired
                }
                ContestStanding::Same | ContestStanding::Conflicts => duplicitous(),
            }
        }
    };
    Ok(verdict)
}

/// Verdict for `winner`, served in `slot`, superseding the other frame.
///
/// A delegated rotation is authoritative only once its delegator seals it, and
/// `prior` holds no delegator log. On a delegated state such a rotation is
/// therefore never named the superseding frame here.
fn superseding_verdict(
    prior: &KeyStateSnapshot,
    winner: &ControllerAuthenticatedFrame,
    slot: ServedFrameSlot,
) -> SameSnFrameVerdict {
    let unanchored_delegated_rotation = prior.view().delegator().is_some()
        && matches!(winner.frame.event(), KeriEvent::DelegatedRotation(_));
    if unanchored_delegated_rotation {
        SameSnFrameVerdict::DelegationEvidenceRequired
    } else {
        SameSnFrameVerdict::Supersedes { superseding: slot }
    }
}

/// Record `recorded` on `prior`, then judge `incoming` contesting it.
fn contest_standing(
    prior: &KeyStateSnapshot,
    recorded: &KeriEvent<'_>,
    incoming: &KeriEvent<'_>,
) -> Result<ContestStanding, VerifyError> {
    let after_recorded = prior.clone().advance(recorded);
    let standing = match after_recorded
        .view()
        .judge_same_sn(incoming, recorded, &[])
        .map_err(VerifyError::ContestEvidence)?
    {
        SameSnVerdict::Duplicate => ContestStanding::Same,
        SameSnVerdict::Supersedes => ContestStanding::Supersedes,
        SameSnVerdict::Duplicitous { .. } => ContestStanding::Conflicts,
        SameSnVerdict::Yields | SameSnVerdict::Undecided => {
            ContestStanding::NeedsDelegationEvidence
        }
    };
    Ok(standing)
}
