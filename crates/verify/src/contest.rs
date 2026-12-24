//! Verified judgment of one authenticated frame contesting an occupied
//! sequence number of an accepted log.

use alloc::vec::Vec;
use keri::{EvidenceError, SameSnVerdict};
use keri_codec::EventMessage;
use keri_events::{KeriEvent, Said};

use crate::VerificationPolicy;
use crate::delegation::{build_verified_contest_chain, check_delegator_chain_policy};
use crate::error::VerifyError;
use crate::event_authentication::{authenticate_conflict_candidate, verify_non_adjacent_duplicate};
use crate::event_coordinate::EventCoordinate;
use crate::kel::{VerifiedKel, validate_event_onto_snapshot};
use crate::kel_stream::PendingEvent;
use crate::signature_budget::SignatureBudget;
use crate::stream_bounds::check_frame_size;

/// Owned `'static` verdict for an authenticated same-sn contest judgment.
///
/// Mirrors [`keri::SameSnVerdict`], except [`crate::Verifier::verify_same_sn_contest`]
/// returns `Supersedes` only after full cryptographic `ingest`/`ingest_delegated`
/// validation on the rewound snapshot and returns `Duplicitous` only after historical
/// controller-signature authentication succeeds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryVerdict {
    /// Identical `(aid, sn, said)` event whose attached signatures verified cleanly.
    Duplicate,
    /// Authenticated recovery event that supersedes the recorded event at `sn`.
    Supersedes,
    /// Authenticated event at `sn` that was already legally superseded by an accepted
    /// recovery rotation (not duplicity).
    AlreadySuperseded {
        /// SAID of the already-accepted event at `sn`.
        recorded_said: Said<'static>,
    },
    /// Authenticated conflicting event at `sn` where no recovery rule applies.
    Duplicitous {
        /// SAID of the already-accepted event at `sn`.
        recorded_said: Said<'static>,
    },
    /// Delegated recovery challenger lost a Rule B2 tie against the incumbent.
    Yields,
    /// Delegated recovery contest lacked deeper ancestor chain evidence (Rule C).
    Undecided,
}

/// Verify an authenticated single-frame same-sn contest against `kel` and verified
/// ancestor delegator KELs (Rules A/B1/B2/B3/C).
pub(crate) fn verify_same_sn_contest_frame(
    policy: VerificationPolicy,
    kel: &VerifiedKel,
    candidate_frame: &[u8],
    delegator_chain: &[&VerifiedKel],
) -> Result<RecoveryVerdict, VerifyError> {
    check_delegator_chain_policy(policy, kel, delegator_chain)?;

    let candidate_msg = parse_single_event_frame(candidate_frame, policy)?;
    let pending = PendingEvent {
        coordinate: EventCoordinate::from_event(candidate_msg.event()),
        event: candidate_msg.event().clone().into_static(),
        body_bytes: candidate_msg.body().to_vec(),
        sigs: candidate_msg.sigs().to_vec(),
        wigs: candidate_msg.wigs().to_vec(),
    };

    let target_sn = pending.coordinate.sn().value();
    let state = kel.state();
    if pending.event.prefix() != state.prefix() {
        return Err(VerifyError::ContestEvidence(
            EvidenceError::IncomingIdentifierMismatch,
        ));
    }
    let state_sn = state.sn().value();
    if target_sn > state_sn {
        return Err(VerifyError::ContestEvidence(
            EvidenceError::IncomingNotStale {
                incoming_sn: target_sn,
                state_sn,
            },
        ));
    }
    let recorded = kel.event_at(target_sn).ok_or(VerifyError::ContestEvidence(
        EvidenceError::IncomingNotStale {
            incoming_sn: target_sn,
            state_sn,
        },
    ))?;

    let mut budget = SignatureBudget::new(policy.max_signature_verification_count());
    if pending.coordinate == *recorded.coordinate() {
        verify_non_adjacent_duplicate(&pending, recorded, kel, &mut budget)?;
        return Ok(RecoveryVerdict::Duplicate);
    }

    let last_est_sn = state.last_establishment().sn.value();
    let contests = if matches!(pending.event, KeriEvent::DelegatedRotation(_))
        && matches!(recorded.event(), KeriEvent::DelegatedRotation(_))
        && target_sn >= last_est_sn
    {
        build_verified_contest_chain(recorded, &pending.event, state.delegator(), delegator_chain)?
    } else {
        Vec::new()
    };

    let verdict = state
        .judge_same_sn(&pending.event, recorded.event(), &contests)
        .map_err(VerifyError::ContestEvidence)?;

    resolve_contest_verdict(
        policy,
        kel,
        recorded,
        &pending,
        verdict,
        delegator_chain,
        &mut budget,
    )
}

fn resolve_contest_verdict(
    policy: VerificationPolicy,
    kel: &VerifiedKel,
    recorded: &crate::kel::VerifiedEvent,
    pending: &PendingEvent<'_>,
    verdict: SameSnVerdict<'_>,
    delegator_chain: &[&VerifiedKel],
    budget: &mut SignatureBudget,
) -> Result<RecoveryVerdict, VerifyError> {
    let target_sn = pending.coordinate.sn().value();
    let state_sn = kel.state().sn().value();
    match verdict {
        SameSnVerdict::Duplicate => {
            verify_non_adjacent_duplicate(pending, recorded, kel, budget)?;
            Ok(RecoveryVerdict::Duplicate)
        }
        SameSnVerdict::Supersedes => {
            let rewound =
                kel.rewind_snapshot_before(target_sn)
                    .ok_or(VerifyError::ContestEvidence(
                        EvidenceError::IncomingNotStale {
                            incoming_sn: target_sn,
                            state_sn,
                        },
                    ))?;
            let direct_delegator = delegator_chain.first().copied();
            let _validated = validate_event_onto_snapshot(
                policy,
                &rewound,
                pending,
                None,
                direct_delegator,
                budget,
            )?;
            Ok(RecoveryVerdict::Supersedes)
        }
        SameSnVerdict::Duplicitous {
            recorded: recorded_said,
        } => {
            let recorded_owned = recorded_said.clone().into_static();
            authenticate_conflict_candidate(kel, pending, budget)?;
            if matches!(pending.event, KeriEvent::Interaction(_))
                && matches!(
                    recorded.event(),
                    KeriEvent::Rotation(_) | KeriEvent::DelegatedRotation(_)
                )
            {
                return Ok(RecoveryVerdict::AlreadySuperseded {
                    recorded_said: recorded_owned,
                });
            }
            Ok(RecoveryVerdict::Duplicitous {
                recorded_said: recorded_owned,
            })
        }
        SameSnVerdict::Yields => {
            authenticate_conflict_candidate(kel, pending, budget)?;
            Ok(RecoveryVerdict::Yields)
        }
        SameSnVerdict::Undecided => {
            authenticate_conflict_candidate(kel, pending, budget)?;
            Ok(RecoveryVerdict::Undecided)
        }
    }
}

fn parse_single_event_frame(
    frame: &[u8],
    policy: VerificationPolicy,
) -> Result<EventMessage<'_>, VerifyError> {
    check_frame_size(policy, frame)?;
    let (message, rest) =
        EventMessage::parse_with_genus(frame, policy.frame_limits(), policy.genus())
            .map_err(VerifyError::EventWire)?;
    if !rest.is_empty() {
        return Err(VerifyError::TrailingBytes);
    }
    Ok(message)
}
