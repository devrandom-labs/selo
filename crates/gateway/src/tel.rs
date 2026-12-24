//! Blindable State TEL (`rip`/`upd`/`bup` + `BLID`) status registry actor and
//! witness-anchored KEL timeliness proof verification (`HLD §6` & `LLD §4.3.5`).
//!
//! Delegates ALL registry state-machine transitions directly to
//! [`selo_verify::Verifier::incept_blindable_registry`] and
//! [`selo_verify::Verifier::advance_blindable_registry`] (zero hand-rolled TEL validation!):
//! - `H-B`: Every `bup`/`upd` requires a prior `rip` inception establishing the authoritative
//!   issuer and chains through `selo-verify` (`Seal::Event { i, s, d }`, contiguous `sn`, exact
//!   `prior` SAID);
//! - `H-C`: Querying a superseded historical subject/BLID (e.g., an issued `sn=1` BLID after
//!   a `sn=2` revocation) fails closed with [`TelProofError::Superseded`] (`409 Conflict`)
//!   rather than serving stale status;
//! - `M-D`: Enforces per-issuer registry quotas (`MAX_REGISTRIES_PER_ISSUER`) alongside the
//!   global cap and NEVER refuses updates/revocations to already-registered registries.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use keri::{BlindableRegistryRejection, BlindableRegistryState};
use keri_codec::{Deserialize as KeriDeserialize, JsonLimits};
use keri_events::{BlindableIlk, BlindableTelEvent, Identifier, KeriEvent, Said, Seal};
use selo_core::{ControllerAid, EventSaid, SequenceNo};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier, VerifyError};
use serde::{Deserialize, Serialize};

const TEL_JSON_LIMITS: JsonLimits = JsonLimits::new(1024, 32);

/// Maximum distinct Blindable TEL registries tracked globally in memory.
const MAX_REGISTRIES: usize = 4_096;

/// Maximum distinct Blindable TEL registries allowed per issuer AID (`M-D`).
const MAX_REGISTRIES_PER_ISSUER: usize = 64;

/// Maximum sequential events retained per registry chain (`rip` + updates), matching the
/// gateway's full verified KEL horizon (`256 * 64`) so no KEL-anchored revocation is blocked
/// by an arbitrary low per-registry cap (`M1`).
const MAX_EVENTS_PER_REGISTRY: usize = 16_384;

/// Failure parsing, storing, or verifying a Blindable TEL status proof.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TelProofError {
    /// Raw TEL event JSON could not be parsed or mismatched its declared metadata/subject.
    #[error("invalid Blindable TEL event JSON: {reason}")]
    InvalidTelEvent {
        /// Diagnostic parser or binding failure.
        reason: String,
    },
    /// Attempted to advance an unknown registry without `rip`, roll back, skip a sequence
    /// number, fork `prior`, or change issuer.
    #[error("TEL transition rejected: {reason}")]
    RollbackOrForkRejected {
        /// Diagnostic description.
        reason: String,
    },
    /// Queried `subject_said` / `BLID` was superseded by a newer registry head (e.g. revoked).
    #[error(
        "TEL subject {queried_subject} was superseded by head sequence {head_sn} (event {head_said})"
    )]
    Superseded {
        /// Subject/BLID queried by the caller.
        queried_subject: String,
        /// Current authoritative registry head sequence number.
        head_sn: u64,
        /// Current authoritative registry head event SAID.
        head_said: String,
    },
    /// No Blindable TEL record was found for `(registry_said, subject_said)`.
    #[error("no Blindable TEL status record found for registry {registry_said}")]
    NotFound {
        /// Registry SAID queried.
        registry_said: String,
    },
    /// The issuer's anchoring KEL event could not be verified or did not seal the TEL event.
    #[error("anchoring KEL timeliness proof invalid: {reason}")]
    UnanchoredTimelinessProof {
        /// Diagnostic verification failure.
        reason: String,
    },
    /// TEL registry index reached global or per-issuer capacity (new registries refused;
    /// updates/revocations to existing registries are never blocked).
    #[error("TEL registry capacity exceeded")]
    CapacityExceeded,
}

/// Inbound submission registering a Blindable TEL (`rip`/`upd`/`bup`) event against its
/// issuer's live witness-verified anchoring KEL sequence number.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TelSubmission {
    /// Subject identifier cryptographically bound to the TEL event:
    /// - For `rip`: the registry SAID (`d`),
    /// - For `bup`: the event's `BLID` (`b`),
    /// - For `upd`: the disclosed ACDC SAID (`td`) if present, otherwise the registry SAID.
    pub subject_said: String,
    /// Issuer controller AID whose KEL anchors this TEL transition.
    pub issuer_aid: ControllerAid,
    /// Sequence number of the issuer's anchoring KEL event (`ixn`/`rot` carrying
    /// `Seal::Event { i: registry, s: tel_sn, d: tel_said }`).
    pub anchoring_kel_sn: SequenceNo,
    /// Canonical JSON bytes of the `rip`, `upd`, or `bup` Blindable TEL event.
    pub tel_event_json: String,
}

/// Stored metadata for one validated, witness-anchored Blindable TEL event (`rip`/`upd`/`bup`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TelEventRecord {
    /// Registry SAID (`d` of `rip` or `rd` of `upd`/`bup`).
    pub registry_said: String,
    /// Subject identifier cryptographically bound to the TEL event.
    pub subject_said: String,
    /// Issuer controller AID whose KEL anchors this TEL event.
    pub issuer_aid: ControllerAid,
    /// Blindable TEL ilk (`"rip"`, `"upd"`, or `"bup"`).
    pub tel_ilk: String,
    /// Self-addressing identifier (`d`) of the TEL event.
    pub tel_event_said: EventSaid,
    /// Prior TEL event SAID (`p`), `None` for `rip`.
    pub prior_tel_said: Option<EventSaid>,
    /// Registry sequence number (`n`, `0` for `rip`).
    pub tel_sn: u64,
    /// Canonical JSON of the TEL event.
    pub tel_event_json: String,
    /// Issuer KEL sequence number sealing `tel_event_said`.
    pub anchoring_kel_sn: SequenceNo,
}

/// Result of looking up a current Blindable TEL head together with its complete `[rip, ..., head]`
/// event chain for self-contained offline verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TelLookupHit {
    /// Current head TEL event record matching the queried `subject_said`.
    pub head: TelEventRecord,
    /// Complete canonical JSON chain `[rip, sn=1, ..., head]`.
    pub registry_chain_json: Vec<String>,
}

/// Witness-anchored Blindable TEL status proof returned by `selo-gateway`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnchoredTelStatusProof {
    /// Validated current-head Blindable TEL event record (`rip`/`upd`/`bup`).
    pub tel: TelEventRecord,
    /// Complete canonical JSON chain `[rip, ..., head]` verified via `selo-verify`.
    pub registry_chain_json: Vec<String>,
    /// Raw CESR frames (KEL events + pooled witness receipts) of the issuer's verified KEL.
    pub anchoring_kel_frames_b64: Vec<String>,
    /// Ordered delegator KEL streams (`[root, ..., immediate_delegator]`) when `tel.issuer_aid`
    /// is a delegated (`dip`) AID; empty for root issuers (`M5`).
    #[serde(default)]
    pub delegator_kel_chains_b64: Vec<Vec<String>>,
}

/// Current snapshot of one registry needed to verify a candidate transition off-actor.
#[derive(Clone, Debug)]
pub struct RegistryHeadSnapshot {
    /// Authoritative issuer AID established by `rip`.
    pub issuer_aid: ControllerAid,
    /// Current `selo-verify` / `keri` Blindable TEL state machine.
    pub state: BlindableRegistryState,
    /// Current head record.
    pub head: TelEventRecord,
}

/// Pre-verified Blindable TEL transition ready for atomic commit inside [`TelRegistryActor`].
#[derive(Clone, Debug)]
pub struct VerifiedTelTransition {
    /// Validated event record.
    pub record: TelEventRecord,
    /// Successor `BlindableRegistryState` produced by `selo-verify`.
    pub next_state: BlindableRegistryState,
    /// Expected prior head SAID (`None` for `rip` inception; `Some(head_said)` for `bup`/`upd`).
    pub expected_prior_head: Option<EventSaid>,
}

const fn ilk_str(ilk: BlindableIlk) -> &'static str {
    match ilk {
        BlindableIlk::Rip => "rip",
        BlindableIlk::Upd => "upd",
        BlindableIlk::Bup => "bup",
    }
}

fn expected_subject_for_event(parsed: &BlindableTelEvent<'_>) -> String {
    match parsed {
        BlindableTelEvent::Inception(rip) => rip.said().to_qb64(),
        BlindableTelEvent::BlindedUpdate(bup) => bup.blid().to_qb64(),
        BlindableTelEvent::Update(upd) => upd
            .disclosure()
            .acdc
            .as_ref()
            .map_or_else(|| parsed.registry().to_qb64(), |acdc| acdc.to_qb64()),
    }
}

fn prior_said_of_event(parsed: &BlindableTelEvent<'_>) -> Option<EventSaid> {
    match parsed {
        BlindableTelEvent::Inception(_) => None,
        BlindableTelEvent::BlindedUpdate(bup) => {
            Some(EventSaid::new(bup.header().prior.clone().into_static()))
        }
        BlindableTelEvent::Update(upd) => {
            Some(EventSaid::new(upd.header().prior.clone().into_static()))
        }
    }
}

/// Lightly extract the target `registry_said` from `tel_event_json` before fetching the
/// current registry snapshot from [`TelRegistryActor`].
///
/// # Errors
/// Returns [`TelProofError::InvalidTelEvent`] if the JSON is not a valid Blindable TEL event.
pub fn parse_tel_registry_said(tel_event_json: &str) -> Result<String, TelProofError> {
    let parsed = BlindableTelEvent::deserialize(tel_event_json.as_bytes(), TEL_JSON_LIMITS)
        .map_err(|err| TelProofError::InvalidTelEvent {
            reason: err.to_string(),
        })?;
    Ok(parsed.registry().to_qb64())
}

struct SealedRegistryEvent {
    sn: u128,
    said: EventSaid,
}

/// Return the highest `(sn, event_said)` sealed for `registry` in `verified_kel`, if any.
fn highest_sealed_registry_event(
    verified_kel: &VerifiedKel,
    registry: &Said<'_>,
) -> Option<SealedRegistryEvent> {
    let mut best: Option<SealedRegistryEvent> = None;
    for accepted in verified_kel.events() {
        for seal in accepted.event().anchors() {
            if let Seal::Event {
                i: Identifier::SelfAddressing(sealed_reg),
                s,
                d,
            } = seal
                && sealed_reg == registry
                && best.as_ref().is_none_or(|cur| s.value() > cur.sn)
            {
                best = Some(SealedRegistryEvent {
                    sn: s.value(),
                    said: EventSaid::new(d.clone().into_static()),
                });
            }
        }
    }
    best
}

/// Fail closed with [`TelProofError::Superseded`] if `verified_kel` already seals a newer
/// transition (`s > head.tel_sn`) for `head.registry_said` (`H1`: prevents serving stale
/// pre-revocation status after gateway restarts or across un-synced replicas!).
///
/// # Errors
/// Returns [`TelProofError::InvalidTelEvent`] if `head.tel_event_json` is malformed, or
/// [`TelProofError::Superseded`] if the issuer's KEL already seals a strictly higher `sn`.
pub fn verify_head_not_superseded_in_kel(
    verified_kel: &VerifiedKel,
    head: &TelEventRecord,
) -> Result<(), TelProofError> {
    let parsed = BlindableTelEvent::deserialize(head.tel_event_json.as_bytes(), TEL_JSON_LIMITS)
        .map_err(|err| TelProofError::InvalidTelEvent {
            reason: err.to_string(),
        })?;
    if let Some(latest) = highest_sealed_registry_event(verified_kel, parsed.registry())
        && latest.sn > u128::from(head.tel_sn)
    {
        let head_sn =
            u64::try_from(latest.sn).map_err(|_overflow| TelProofError::InvalidTelEvent {
                reason: String::from("sealed TEL sequence number exceeds u64"),
            })?;
        return Err(TelProofError::Superseded {
            queried_subject: head.subject_said.clone(),
            head_sn,
            head_said: latest.said.to_qb64(),
        });
    }
    Ok(())
}

fn classify_tel_advance_error(err: &VerifyError) -> TelProofError {
    match err {
        VerifyError::InsufficientWitnessPolicy => TelProofError::UnanchoredTimelinessProof {
            reason: err.to_string(),
        },
        VerifyError::BlindableRegistry(inner)
            if matches!(
                inner.as_ref(),
                BlindableRegistryRejection::MissingAnchor
                    | BlindableRegistryRejection::AnchorIssuerMismatch { .. }
                    | BlindableRegistryRejection::UnsealedEvent
            ) =>
        {
            TelProofError::UnanchoredTimelinessProof {
                reason: err.to_string(),
            }
        }
        other => TelProofError::RollbackOrForkRejected {
            reason: other.to_string(),
        },
    }
}

fn verify_anchoring_sn_matches_event_seal(
    verified_kel: &VerifiedKel,
    expected_issuer: &ControllerAid,
    anchoring_kel_sn: SequenceNo,
    parsed: &BlindableTelEvent<'_>,
) -> Result<(), TelProofError> {
    let verified_issuer = ControllerAid::new(verified_kel.state().prefix().clone().into_static())
        .map_err(|err| TelProofError::UnanchoredTimelinessProof {
        reason: err.to_string(),
    })?;
    if &verified_issuer != expected_issuer {
        return Err(TelProofError::UnanchoredTimelinessProof {
            reason: String::from("KEL prefix does not match TEL issuer AID"),
        });
    }
    let anchoring = verified_kel
        .event_at(anchoring_kel_sn.value())
        .ok_or_else(|| TelProofError::UnanchoredTimelinessProof {
            reason: format!(
                "KEL missing anchoring event at sn {}",
                anchoring_kel_sn.value()
            ),
        })?;
    let anchoring_event =
        KeriEvent::deserialize(anchoring.body_bytes(), TEL_JSON_LIMITS).map_err(|err| {
            TelProofError::UnanchoredTimelinessProof {
                reason: err.to_string(),
            }
        })?;
    let sealed = anchoring_event.anchors().iter().any(|seal| {
        matches!(
            seal,
            Seal::Event {
                i: Identifier::SelfAddressing(registry),
                s,
                d,
            } if registry == parsed.registry()
                && s.value() == parsed.sn().value()
                && d == parsed.said()
        )
    });
    if !sealed {
        return Err(TelProofError::UnanchoredTimelinessProof {
            reason: String::from(
                "declared anchoring_kel_sn does not carry Seal::Event for (registry, sn, said)",
            ),
        });
    }
    Ok(())
}

enum RegistryAdvanceOutcome {
    Advanced {
        next_state: Box<BlindableRegistryState>,
        expected_prior_head: Option<EventSaid>,
    },
    Idempotent(Box<VerifiedTelTransition>),
}

fn advance_verified_registry_state(
    parsed: &BlindableTelEvent<'_>,
    tel_event_said: &EventSaid,
    tel_sn: u64,
    submission: &TelSubmission,
    verified_kel: &VerifiedKel,
    existing: Option<&RegistryHeadSnapshot>,
    policy: VerificationPolicy,
) -> Result<RegistryAdvanceOutcome, TelProofError> {
    let verifier = Verifier::new(policy);
    match (parsed, existing) {
        (BlindableTelEvent::Inception(rip), None) => {
            if rip.issuer() != submission.issuer_aid.as_identifier() {
                return Err(TelProofError::InvalidTelEvent {
                    reason: String::from("rip issuer field does not match submission.issuer_aid"),
                });
            }
            let next_state = verifier
                .incept_blindable_registry(submission.tel_event_json.as_bytes(), verified_kel)
                .map_err(|err| TelProofError::UnanchoredTimelinessProof {
                    reason: err.to_string(),
                })?;
            Ok(RegistryAdvanceOutcome::Advanced {
                next_state: Box::new(next_state),
                expected_prior_head: None,
            })
        }
        (BlindableTelEvent::Inception(_), Some(head_snap)) => {
            if head_snap.head.tel_sn == 0
                && &head_snap.head.tel_event_said == tel_event_said
                && head_snap.issuer_aid == submission.issuer_aid
            {
                return Ok(RegistryAdvanceOutcome::Idempotent(Box::new(
                    VerifiedTelTransition {
                        record: head_snap.head.clone(),
                        next_state: head_snap.state.clone(),
                        expected_prior_head: None,
                    },
                )));
            }
            Err(TelProofError::RollbackOrForkRejected {
                reason: String::from("registry already incepted; cannot overwrite with rip"),
            })
        }
        (BlindableTelEvent::BlindedUpdate(_) | BlindableTelEvent::Update(_), None) => {
            Err(TelProofError::RollbackOrForkRejected {
                reason: String::from(
                    "registry must be incepted via rip before submitting bup/upd updates",
                ),
            })
        }
        (BlindableTelEvent::BlindedUpdate(_) | BlindableTelEvent::Update(_), Some(head_snap)) => {
            if head_snap.issuer_aid != submission.issuer_aid {
                return Err(TelProofError::RollbackOrForkRejected {
                    reason: String::from("TEL issuer does not match registry rip issuer"),
                });
            }
            if tel_sn == head_snap.head.tel_sn && &head_snap.head.tel_event_said == tel_event_said {
                return Ok(RegistryAdvanceOutcome::Idempotent(Box::new(
                    VerifiedTelTransition {
                        record: head_snap.head.clone(),
                        next_state: head_snap.state.clone(),
                        expected_prior_head: head_snap.head.prior_tel_said.clone(),
                    },
                )));
            }
            if tel_sn <= head_snap.head.tel_sn {
                return Err(TelProofError::RollbackOrForkRejected {
                    reason: format!(
                        "TEL sequence {tel_sn} cannot roll back or replace head sequence {}",
                        head_snap.head.tel_sn
                    ),
                });
            }
            let next_state = verifier
                .advance_blindable_registry(
                    &head_snap.state,
                    submission.tel_event_json.as_bytes(),
                    verified_kel,
                )
                .map_err(|err| classify_tel_advance_error(&err))?;
            Ok(RegistryAdvanceOutcome::Advanced {
                next_state: Box::new(next_state),
                expected_prior_head: Some(head_snap.head.tel_event_said.clone()),
            })
        }
    }
}

/// Verify `submission` against `verified_kel` and the optional current `existing` registry
/// head strictly through [`selo_verify::Verifier::incept_blindable_registry`] /
/// [`selo_verify::Verifier::advance_blindable_registry`] (`H-B`).
///
/// # Errors
/// Returns [`TelProofError`] if parsing, subject binding, `rip`-first requirement, issuer
/// continuity, `selo-verify` state transition, or `anchoring_kel_sn` seal binding fails.
pub fn verify_tel_transition(
    submission: &TelSubmission,
    verified_kel: &VerifiedKel,
    existing: Option<&RegistryHeadSnapshot>,
    policy: VerificationPolicy,
) -> Result<VerifiedTelTransition, TelProofError> {
    let parsed =
        BlindableTelEvent::deserialize(submission.tel_event_json.as_bytes(), TEL_JSON_LIMITS)
            .map_err(|err| TelProofError::InvalidTelEvent {
                reason: err.to_string(),
            })?;
    let expected_subject = expected_subject_for_event(&parsed);
    if submission.subject_said != expected_subject {
        return Err(TelProofError::InvalidTelEvent {
            reason: String::from(
                "subject_said does not match the TEL event's cryptographic subject",
            ),
        });
    }
    let tel_event_said = EventSaid::new(parsed.said().clone().into_static());
    let tel_sn =
        u64::try_from(parsed.sn().value()).map_err(|_overflow| TelProofError::InvalidTelEvent {
            reason: String::from("TEL sequence number exceeds u64"),
        })?;

    let (next_state, expected_prior_head) = match advance_verified_registry_state(
        &parsed,
        &tel_event_said,
        tel_sn,
        submission,
        verified_kel,
        existing,
        policy,
    )? {
        RegistryAdvanceOutcome::Idempotent(transition) => return Ok(*transition),
        RegistryAdvanceOutcome::Advanced {
            next_state,
            expected_prior_head,
        } => (*next_state, expected_prior_head),
    };

    verify_anchoring_sn_matches_event_seal(
        verified_kel,
        &submission.issuer_aid,
        submission.anchoring_kel_sn,
        &parsed,
    )?;

    let record = TelEventRecord {
        registry_said: parsed.registry().to_qb64(),
        subject_said: submission.subject_said.clone(),
        issuer_aid: submission.issuer_aid.clone(),
        tel_ilk: ilk_str(parsed.ilk()).to_owned(),
        tel_event_said,
        prior_tel_said: prior_said_of_event(&parsed),
        tel_sn,
        tel_event_json: submission.tel_event_json.clone(),
        anchoring_kel_sn: submission.anchoring_kel_sn,
    };
    Ok(VerifiedTelTransition {
        record,
        next_state,
        expected_prior_head,
    })
}

struct RegistryLedger {
    issuer_aid: ControllerAid,
    state: BlindableRegistryState,
    head: TelEventRecord,
    chain_json: Vec<String>,
    known_subjects: BTreeSet<String>,
}

/// Pure Bombay actor indexing witness-anchored Blindable TEL registries in memory (zero DB),
/// enforcing `rip`-first `selo-verify` FSM progression, fail-closed superseded-BLID
/// rejection (`H-C`), and per-issuer quotas that never block updates to existing registries
/// (`M-D`).
#[derive(Default)]
pub struct TelRegistryActor {
    registries: BTreeMap<String, RegistryLedger>,
    issuer_registry_counts: BTreeMap<ControllerAid, usize>,
}

#[bombay::actor]
impl TelRegistryActor {
    /// Read the current [`RegistryHeadSnapshot`] for `registry_said` so the edge layer can
    /// verify a candidate transition off-actor via `selo-verify`.
    #[must_use]
    pub fn registry_head_snapshot(&self, registry_said: String) -> Option<RegistryHeadSnapshot> {
        self.registries
            .get(&registry_said)
            .map(|ledger| RegistryHeadSnapshot {
                issuer_aid: ledger.issuer_aid.clone(),
                state: ledger.state.clone(),
                head: ledger.head.clone(),
            })
    }

    /// Atomically commit a `selo-verify`-verified [`VerifiedTelTransition`], re-checking
    /// optimistic concurrency on `expected_prior_head` and enforcing per-issuer/global
    /// registry quotas strictly on NEW registries (never blocking revocations on existing
    /// registries!).
    ///
    /// # Errors
    /// Returns [`TelProofError::RollbackOrForkRejected`] or [`TelProofError::CapacityExceeded`].
    pub fn commit_verified_transition(
        &mut self,
        transition: VerifiedTelTransition,
    ) -> Result<TelEventRecord, TelProofError> {
        let VerifiedTelTransition {
            record,
            next_state,
            expected_prior_head,
        } = transition;

        if let Some(ledger) = self.registries.get_mut(&record.registry_said) {
            if ledger.issuer_aid != record.issuer_aid {
                return Err(TelProofError::RollbackOrForkRejected {
                    reason: String::from("TEL issuer does not match registry rip issuer"),
                });
            }
            if record.tel_sn == ledger.head.tel_sn
                && record.tel_event_said == ledger.head.tel_event_said
            {
                return Ok(ledger.head.clone());
            }
            let expected_sn = ledger.head.tel_sn.checked_add(1);
            if expected_sn != Some(record.tel_sn)
                || expected_prior_head.as_ref() != Some(&ledger.head.tel_event_said)
                || record.prior_tel_said.as_ref() != Some(&ledger.head.tel_event_said)
            {
                return Err(TelProofError::RollbackOrForkRejected {
                    reason: String::from(
                        "concurrent or non-contiguous TEL update rejected against registry head",
                    ),
                });
            }
            if ledger.chain_json.len() >= MAX_EVENTS_PER_REGISTRY {
                return Err(TelProofError::CapacityExceeded);
            }
            ledger.state = next_state;
            ledger.chain_json.push(record.tel_event_json.clone());
            let _ = ledger.known_subjects.insert(record.subject_said.clone());
            ledger.head = record.clone();
            return Ok(record);
        }

        // New registry: MUST be a `rip` inception (`sn == 0`, `expected_prior_head == None`).
        if record.tel_sn != 0 || expected_prior_head.is_some() {
            return Err(TelProofError::RollbackOrForkRejected {
                reason: String::from("new registry must start with sn=0 rip inception"),
            });
        }
        let issuer_count = self
            .issuer_registry_counts
            .get(&record.issuer_aid)
            .copied()
            .unwrap_or(0);
        if issuer_count >= MAX_REGISTRIES_PER_ISSUER || self.registries.len() >= MAX_REGISTRIES {
            return Err(TelProofError::CapacityExceeded);
        }
        let next_issuer_count = issuer_count
            .checked_add(1)
            .ok_or(TelProofError::CapacityExceeded)?;
        let _ = self
            .issuer_registry_counts
            .insert(record.issuer_aid.clone(), next_issuer_count);
        let mut known_subjects = BTreeSet::new();
        let _ = known_subjects.insert(record.subject_said.clone());
        let _ = self.registries.insert(
            record.registry_said.clone(),
            RegistryLedger {
                issuer_aid: record.issuer_aid.clone(),
                state: next_state,
                head: record.clone(),
                chain_json: vec![record.tel_event_json.clone()],
                known_subjects,
            },
        );
        Ok(record)
    }

    /// Look up the current authoritative Blindable TEL head for `(registry_said, subject_said)`.
    ///
    /// Returns [`TelProofError::Superseded`] (`409 Conflict`) if `subject_said` belonged to
    /// an earlier sequence number of this registry that has since been superseded (e.g., an
    /// issued `BLID` after revocation!).
    ///
    /// # Errors
    /// Returns [`TelProofError::Superseded`] or [`TelProofError::NotFound`].
    pub fn lookup_tel_event(
        &self,
        registry_said: String,
        subject_said: String,
    ) -> Result<TelLookupHit, TelProofError> {
        let ledger = self
            .registries
            .get(&registry_said)
            .ok_or(TelProofError::NotFound { registry_said })?;
        if ledger.head.subject_said == subject_said {
            return Ok(TelLookupHit {
                head: ledger.head.clone(),
                registry_chain_json: ledger.chain_json.clone(),
            });
        }
        if ledger.known_subjects.contains(&subject_said) {
            return Err(TelProofError::Superseded {
                queried_subject: subject_said,
                head_sn: ledger.head.tel_sn,
                head_said: ledger.head.tel_event_said.to_qb64(),
            });
        }
        Err(TelProofError::NotFound {
            registry_said: ledger.head.registry_said.clone(),
        })
    }
}

fn decode_kel_frames_b64(frames_b64: &[String]) -> Result<Vec<u8>, TelProofError> {
    let mut stream = Vec::new();
    for encoded in frames_b64 {
        let frame = URL_SAFE_NO_PAD.decode(encoded.as_bytes()).map_err(|err| {
            TelProofError::UnanchoredTimelinessProof {
                reason: err.to_string(),
            }
        })?;
        stream.extend_from_slice(&frame);
    }
    Ok(stream)
}

/// Offline verifier proving that `proof.anchoring_kel_frames_b64` (and any ordered
/// `proof.delegator_kel_chains_b64` for delegated `dip` issuers) verify under `policy`,
/// `proof.registry_chain_json` replays cleanly from `rip` through `proof.tel` via
/// [`selo_verify::Verifier::incept_blindable_registry`] and
/// [`selo_verify::Verifier::advance_blindable_registry`], every field of `proof.tel` matches
/// the chain head and its anchoring KEL event, AND the issuer's verified KEL contains NO
/// strictly newer `Seal::Event` superseding `proof.tel.tel_sn` (`H1`, `H-B`, `H-C`, `M5`).
///
/// # Errors
/// Returns [`TelProofError`] on any chain, metadata, KEL, witness-floor, delegation, or
/// superseded-head failure.
pub fn verify_anchored_tel_timeliness(
    proof: &AnchoredTelStatusProof,
    policy: VerificationPolicy,
) -> Result<(), TelProofError> {
    if proof.registry_chain_json.is_empty() {
        return Err(TelProofError::InvalidTelEvent {
            reason: String::from("registry_chain_json must contain at least the rip inception"),
        });
    }
    let verifier = Verifier::new(policy);
    let kel_stream = decode_kel_frames_b64(&proof.anchoring_kel_frames_b64)?;

    // M5: Verify ordered delegator chain `[root, ..., immediate_delegator]` when present!
    let verified_kel = if proof.delegator_kel_chains_b64.is_empty() {
        verifier.verify_kel_stream(&kel_stream)
    } else {
        let mut parent: Option<VerifiedKel> = None;
        for delegator_frames in &proof.delegator_kel_chains_b64 {
            let delegator_stream = decode_kel_frames_b64(delegator_frames)?;
            let verified_delegator = match &parent {
                None => verifier.verify_kel_stream(&delegator_stream),
                Some(prev) => verifier.verify_delegated_kel_stream(&delegator_stream, prev),
            }
            .map_err(|err| TelProofError::UnanchoredTimelinessProof {
                reason: err.to_string(),
            })?;
            parent = Some(verified_delegator);
        }
        let immediate = parent.ok_or_else(|| TelProofError::UnanchoredTimelinessProof {
            reason: String::from("missing immediate delegator KEL"),
        })?;
        verifier.verify_delegated_kel_stream(&kel_stream, &immediate)
    }
    .map_err(|err| TelProofError::UnanchoredTimelinessProof {
        reason: err.to_string(),
    })?;

    let (first_json, rest_json) =
        proof
            .registry_chain_json
            .split_first()
            .ok_or_else(|| TelProofError::InvalidTelEvent {
                reason: String::from("empty registry chain"),
            })?;
    let mut reg_state = verifier
        .incept_blindable_registry(first_json.as_bytes(), &verified_kel)
        .map_err(|err| TelProofError::UnanchoredTimelinessProof {
            reason: err.to_string(),
        })?;
    for next_json in rest_json {
        reg_state = verifier
            .advance_blindable_registry(&reg_state, next_json.as_bytes(), &verified_kel)
            .map_err(|err| classify_tel_advance_error(&err))?;
    }

    let head_json =
        proof
            .registry_chain_json
            .last()
            .ok_or_else(|| TelProofError::InvalidTelEvent {
                reason: String::from("empty registry chain"),
            })?;
    if head_json != &proof.tel.tel_event_json {
        return Err(TelProofError::InvalidTelEvent {
            reason: String::from("proof.tel.tel_event_json does not match registry chain head"),
        });
    }

    let parsed_head = BlindableTelEvent::deserialize(head_json.as_bytes(), TEL_JSON_LIMITS)
        .map_err(|err| TelProofError::InvalidTelEvent {
            reason: err.to_string(),
        })?;
    let parsed_said = EventSaid::new(parsed_head.said().clone().into_static());
    if parsed_said != proof.tel.tel_event_said
        || parsed_head.registry().to_qb64() != proof.tel.registry_said
        || ilk_str(parsed_head.ilk()) != proof.tel.tel_ilk
        || parsed_head.sn().value() != u128::from(proof.tel.tel_sn)
        || expected_subject_for_event(&parsed_head) != proof.tel.subject_said
        || prior_said_of_event(&parsed_head) != proof.tel.prior_tel_said
    {
        return Err(TelProofError::InvalidTelEvent {
            reason: String::from("proof.tel metadata does not match verified chain head"),
        });
    }

    verify_anchoring_sn_matches_event_seal(
        &verified_kel,
        &proof.tel.issuer_aid,
        proof.tel.anchoring_kel_sn,
        &parsed_head,
    )?;

    // H1: Fail closed if the issuer's verified KEL already seals any transition s > head.tel_sn!
    verify_head_not_superseded_in_kel(&verified_kel, &proof.tel)
}
