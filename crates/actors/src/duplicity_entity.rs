//! Durable duplicity-evidence log aggregate (`DuplicityEntity`), keyed by [`ControllerAid`].
//!
//! Only two cryptographically verified, conflicting frames signed by the controller at the
//! same sequence number (`SameSnFrameVerdict::Duplicitous`) may move a controller into
//! [`DuplicityStanding::Duplicitous`]. Forged or corrupt frames served by a rogue witness
//! are refused here and never convict the controller.

use std::collections::BTreeSet;
use std::fmt;
use std::hash::{Hash, Hasher};

use cesr::core::matter::code::DigestCode;
use cesr::crypto::digest;
use keri::KeyStateSnapshot;
use keri_events::Said;
use mnesis::{AggregateState, DomainEvent, Events, Handle, aggregate, events};
use selo_bombay::{DuplicityEvidence, DuplicityStanding};
use selo_core::{CesrFrame, ControllerAid, DelEvidenceSaid, SequenceNo};
use selo_verify::{SameSnFrameVerdict, ServedFrameSlot, VerificationPolicy, Verifier};
use serde::{Deserialize, Serialize};

const DEL_EVIDENCE_DOMAIN: &[u8] = b"selo.del-evidence.v1\0";

/// Stream key of one controller's duplicity log in the event store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DuplicityAggregateId {
    subject: ControllerAid,
    qb64: String,
}

impl DuplicityAggregateId {
    /// Controller whose duplicity standing this stream tracks.
    #[must_use]
    pub const fn subject(&self) -> &ControllerAid {
        &self.subject
    }
}

impl From<ControllerAid> for DuplicityAggregateId {
    fn from(subject: ControllerAid) -> Self {
        let qb64 = subject.to_qb64();
        Self { subject, qb64 }
    }
}

impl Hash for DuplicityAggregateId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.qb64.hash(state);
    }
}

impl fmt::Display for DuplicityAggregateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.qb64)
    }
}

impl AsRef<[u8]> for DuplicityAggregateId {
    fn as_ref(&self) -> &[u8] {
        self.qb64.as_bytes()
    }
}

/// Canonical order-independent [`DelEvidenceSaid`] over `(subject, sn, min(a, b), max(a, b))`.
///
/// Reporting the same conflicting pair in either order `(first, second)` or `(second, first)`
/// produces the exact same evidence SAID, making deduplication idempotent.
///
/// # Errors
/// Returns [`DuplicityRejection::EvidenceDigestUnavailable`] if `BLAKE3-256` digest
/// construction fails.
pub fn derive_duplicity_evidence_said(
    subject: &ControllerAid,
    sn: SequenceNo,
    first_said: &Said<'_>,
    second_said: &Said<'_>,
) -> Result<DelEvidenceSaid, DuplicityRejection> {
    let first_text = first_said.to_qb64();
    let second_text = second_said.to_qb64();
    let (low, high) = if first_text <= second_text {
        (first_text, second_text)
    } else {
        (second_text, first_text)
    };
    let mut material = Vec::new();
    material.extend_from_slice(DEL_EVIDENCE_DOMAIN);
    material.extend_from_slice(subject.to_qb64().as_bytes());
    material.push(0);
    material.extend_from_slice(&sn.value().to_be_bytes());
    material.extend_from_slice(low.as_bytes());
    material.push(0);
    material.extend_from_slice(high.as_bytes());
    let matter = digest(DigestCode::Blake3_256, &material)
        .map_err(|_err| DuplicityRejection::EvidenceDigestUnavailable)?;
    Ok(DelEvidenceSaid::new(Said::from_matter(matter)))
}

/// Durable event emitted by [`DuplicityEntity`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, DomainEvent)]
pub enum DuplicityEvent {
    /// Witnesses agreed through `observed_through` with no verified duplicity.
    ConsistentThrough {
        /// Latest consistent sequence number observed.
        observed_through: SequenceNo,
    },
    /// Two verified controller-signed conflicting frames were recorded.
    EvidenceRecorded(Box<DuplicityEvidence>),
}

/// Folded watcher state for one controller.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DuplicityLogState {
    standing: DuplicityStanding,
    recorded_saids: BTreeSet<DelEvidenceSaid>,
}

impl DuplicityLogState {
    /// Current duplicity standing for this controller.
    #[must_use]
    pub const fn standing(&self) -> &DuplicityStanding {
        &self.standing
    }

    /// Whether `evidence_said` has already been durably recorded.
    #[must_use]
    pub fn contains_evidence(&self, evidence_said: &DelEvidenceSaid) -> bool {
        self.recorded_saids.contains(evidence_said)
    }
}

impl AggregateState for DuplicityLogState {
    type Event = DuplicityEvent;

    fn initial() -> Self {
        Self {
            standing: DuplicityStanding::Unobserved,
            recorded_saids: BTreeSet::new(),
        }
    }

    fn apply(mut self, event: &Self::Event) -> Self {
        match event {
            DuplicityEvent::ConsistentThrough { observed_through } => match &self.standing {
                DuplicityStanding::Unobserved => {
                    self.standing = DuplicityStanding::Consistent {
                        observed_through: *observed_through,
                    };
                }
                DuplicityStanding::Consistent {
                    observed_through: current,
                } if *observed_through > *current => {
                    self.standing = DuplicityStanding::Consistent {
                        observed_through: *observed_through,
                    };
                }
                DuplicityStanding::Consistent { .. } | DuplicityStanding::Duplicitous { .. } => {}
            },
            DuplicityEvent::EvidenceRecorded(evidence) => {
                self.recorded_saids.insert(evidence.evidence_said.clone());
                if !matches!(self.standing, DuplicityStanding::Duplicitous { .. }) {
                    self.standing = DuplicityStanding::Duplicitous {
                        evidence: evidence.clone(),
                    };
                }
            }
        }
        self
    }
}

/// Record that witnesses agreed through `observed_through` for `subject`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordConsistentObservation {
    /// Observed controller.
    pub subject: ControllerAid,
    /// Sequence number up to which witnesses agreed.
    pub observed_through: SequenceNo,
}

/// Submit two candidate frames at the same successor position of `prior_state` for
/// cryptographic duplicity adjudication.
#[derive(Clone, Debug)]
pub struct RecordVerifiedDuplicity {
    /// Controller whose frames are compared.
    pub subject: ControllerAid,
    /// Accepted key state immediately preceding both frames.
    pub prior_state: KeyStateSnapshot,
    /// First candidate frame.
    pub first: CesrFrame,
    /// Second candidate frame.
    pub second: CesrFrame,
}

/// Why [`DuplicityEntity`] refused a duplicity report without convicting the controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DuplicityRejection {
    /// The supplied prior key state belongs to a different controller.
    #[error("the prior key state does not belong to the named controller")]
    PriorStateMismatch,
    /// One of the candidate frames failed parsing as a single key event.
    #[error("a candidate frame failed parsing as a single key event")]
    MalformedFrame {
        /// Which candidate frame failed to parse.
        faulty: ServedFrameSlot,
    },
    /// Both candidate frames failed parsing as single key events.
    #[error("both candidate frames failed parsing as single key events")]
    BothFramesMalformed,
    /// Both frames are identical and authenticated; no duplicity occurred.
    #[error("both frames are consistent")]
    Consistent,
    /// One frame legally supersedes the other under KERI recovery rules.
    #[error("one frame legally supersedes the other")]
    SupersedingRecovery {
        /// Which frame superseded the other.
        superseding: ServedFrameSlot,
    },
    /// Exactly one frame failed controller signature authentication (rogue witness fault).
    #[error("one served frame failed controller authentication")]
    InvalidFrameServed {
        /// Which frame failed authentication.
        faulty: ServedFrameSlot,
    },
    /// Neither frame passed controller signature authentication.
    #[error("both served frames failed controller authentication")]
    BothFramesInvalid,
    /// A delegated rotation contest requires delegator anchoring evidence before judging.
    #[error("delegator anchoring evidence is required to judge this contest")]
    DelegationEvidenceRequired,
    /// Cryptographic comparison exceeded verification budget or contest consistency bounds.
    #[error("duplicity discrimination failed verification bounds")]
    VerificationFailed,
    /// Digest construction failed while deriving the evidence SAID.
    #[error("failed to derive canonical duplicity evidence SAID")]
    EvidenceDigestUnavailable,
}

/// Durable duplicity log aggregate for one controller.
#[aggregate(state = DuplicityLogState, error = DuplicityRejection, id = DuplicityAggregateId)]
pub struct DuplicityEntity;

impl Handle<RecordConsistentObservation> for DuplicityEntity {
    fn handle(
        state: &DuplicityLogState,
        command: RecordConsistentObservation,
    ) -> Result<Option<Events<DuplicityEvent>>, DuplicityRejection> {
        match state.standing() {
            DuplicityStanding::Duplicitous { .. } => Ok(None),
            DuplicityStanding::Consistent { observed_through }
                if command.observed_through <= *observed_through =>
            {
                Ok(None)
            }
            DuplicityStanding::Unobserved | DuplicityStanding::Consistent { .. } => {
                Ok(Some(events![DuplicityEvent::ConsistentThrough {
                    observed_through: command.observed_through,
                }]))
            }
        }
    }
}

impl Handle<RecordVerifiedDuplicity> for DuplicityEntity {
    fn handle(
        state: &DuplicityLogState,
        command: RecordVerifiedDuplicity,
    ) -> Result<Option<Events<DuplicityEvent>>, DuplicityRejection> {
        if command.prior_state.view().prefix() != command.subject.as_identifier() {
            return Err(DuplicityRejection::PriorStateMismatch);
        }
        let verifier = Verifier::new(VerificationPolicy::standard());
        let first_parsed = verifier.parse_event_frame(command.first.shared().clone());
        let second_parsed = verifier.parse_event_frame(command.second.shared().clone());
        let (first_parsed, second_parsed) = match (first_parsed, second_parsed) {
            (Ok(first), Ok(second)) => (first, second),
            (Err(_), Ok(_)) => {
                return Err(DuplicityRejection::MalformedFrame {
                    faulty: ServedFrameSlot::First,
                });
            }
            (Ok(_), Err(_)) => {
                return Err(DuplicityRejection::MalformedFrame {
                    faulty: ServedFrameSlot::Second,
                });
            }
            (Err(_), Err(_)) => return Err(DuplicityRejection::BothFramesMalformed),
        };

        let verdict = verifier
            .discriminate_same_sn_frames(&command.prior_state, &first_parsed, &second_parsed)
            .map_err(|_err| DuplicityRejection::VerificationFailed)?;
        match verdict {
            SameSnFrameVerdict::Duplicitous { first, second } => {
                let sn = SequenceNo::from(first_parsed.sequence_no());
                let evidence_said =
                    derive_duplicity_evidence_said(&command.subject, sn, &first, &second)?;
                if state.contains_evidence(&evidence_said) {
                    return Ok(None);
                }
                let (canonical_first, canonical_second) = if first.to_qb64() <= second.to_qb64() {
                    (command.first, command.second)
                } else {
                    (command.second, command.first)
                };
                Ok(Some(events![DuplicityEvent::EvidenceRecorded(Box::new(
                    DuplicityEvidence {
                        evidence_said,
                        subject: command.subject,
                        sn,
                        first: canonical_first,
                        second: canonical_second,
                    },
                ))]))
            }
            SameSnFrameVerdict::Consistent => Err(DuplicityRejection::Consistent),
            SameSnFrameVerdict::Supersedes { superseding } => {
                Err(DuplicityRejection::SupersedingRecovery { superseding })
            }
            SameSnFrameVerdict::InvalidFrameServed { faulty, .. } => {
                Err(DuplicityRejection::InvalidFrameServed { faulty })
            }
            SameSnFrameVerdict::BothFramesInvalid { .. } => {
                Err(DuplicityRejection::BothFramesInvalid)
            }
            SameSnFrameVerdict::DelegationEvidenceRequired => {
                Err(DuplicityRejection::DelegationEvidenceRequired)
            }
        }
    }
}
