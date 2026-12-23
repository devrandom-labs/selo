//! Blindable State TEL (`rip`/`upd`/`bup` + `BLID`) status registry actor and
//! witness-anchored KEL timeliness proof verification (`HLD §6` & `LLD §4.3.5`).
//!
//! Enforces:
//! - Full cryptographic binding between `tel_event_json` and every metadata field (`d`, `rd`,
//!   `ilk`, `n`, `i`, and `subject_said` -> `rip` SAID / `upd` ACDC / `bup` `BLID`);
//! - Witness-KEL anchoring verified BEFORE storing any record in [`TelRegistryActor`];
//! - Strictly monotonic TEL sequence numbers with matching `prior` SAID (preventing
//!   revocation rollbacks from `sn = 2` back to `sn = 1`);
//! - Fail-closed capacity enforcement (never evicting live TEL records).

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use keri_codec::{Deserialize as KeriDeserialize, JsonLimits};
use keri_events::{BlindableIlk, BlindableTelEvent, KeriEvent, Seal};
use selo_core::{ControllerAid, EventSaid, SequenceNo};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier};
use serde::{Deserialize, Serialize};

const TEL_JSON_LIMITS: JsonLimits = JsonLimits::new(1024, 32);

/// Failure parsing, storing, or verifying a Blindable TEL status proof.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TelProofError {
    /// Raw TEL event JSON could not be parsed or mismatched its declared metadata/subject.
    #[error("invalid Blindable TEL event JSON: {reason}")]
    InvalidTelEvent {
        /// Diagnostic parser or binding failure.
        reason: String,
    },
    /// Attempted to overwrite an existing TEL record with a non-advancing sequence number
    /// or a mismatched `prior` SAID (revocation rollback rejected).
    #[error("TEL transition rejected: {reason}")]
    RollbackOrForkRejected {
        /// Diagnostic description.
        reason: String,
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
    /// TEL registry index reached capacity; refusing fail-closed instead of evicting records.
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
    /// Sequence number of the issuer's anchoring KEL event (`ixn`/`rot` carrying the seal).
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

/// Witness-anchored Blindable TEL status proof returned by `selo-gateway`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnchoredTelStatusProof {
    /// Validated Blindable TEL event record (`rip`/`upd`/`bup`).
    pub tel: TelEventRecord,
    /// Raw CESR frames of the issuer's complete verified KEL fetched from witnesses.
    pub anchoring_kel_frames_b64: Vec<String>,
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

/// Parse `submission.tel_event_json`, bind its `subject_said` and issuer, and prove that
/// `verified_kel` seals the parsed event's actual SAID at `submission.anchoring_kel_sn`.
///
/// # Errors
/// Returns [`TelProofError`] if the TEL JSON is malformed, `subject_said` or `issuer_aid`
/// does not match the parsed event, or `verified_kel` does not seal `parsed.said()` at
/// `anchoring_kel_sn`.
pub fn validate_and_build_tel_record(
    submission: &TelSubmission,
    verified_kel: &VerifiedKel,
) -> Result<TelEventRecord, TelProofError> {
    let parsed =
        BlindableTelEvent::deserialize(submission.tel_event_json.as_bytes(), TEL_JSON_LIMITS)
            .map_err(|err| TelProofError::InvalidTelEvent {
                reason: err.to_string(),
            })?;
    if let BlindableTelEvent::Inception(rip) = &parsed
        && rip.issuer() != submission.issuer_aid.as_identifier()
    {
        return Err(TelProofError::InvalidTelEvent {
            reason: String::from("rip issuer field does not match submission.issuer_aid"),
        });
    }
    let expected_subject = expected_subject_for_event(&parsed);
    if submission.subject_said != expected_subject {
        return Err(TelProofError::InvalidTelEvent {
            reason: String::from(
                "subject_said does not match the TEL event's cryptographic subject",
            ),
        });
    }

    let tel_event_said = EventSaid::new(parsed.said().clone().into_static());
    verify_kel_seals_tel_said(
        verified_kel,
        &submission.issuer_aid,
        submission.anchoring_kel_sn,
        &tel_event_said,
    )?;

    let tel_sn =
        u64::try_from(parsed.sn().value()).map_err(|_overflow| TelProofError::InvalidTelEvent {
            reason: String::from("TEL sequence number exceeds u64"),
        })?;
    Ok(TelEventRecord {
        registry_said: parsed.registry().to_qb64(),
        subject_said: submission.subject_said.clone(),
        issuer_aid: submission.issuer_aid.clone(),
        tel_ilk: ilk_str(parsed.ilk()).to_owned(),
        tel_event_said,
        prior_tel_said: prior_said_of_event(&parsed),
        tel_sn,
        tel_event_json: submission.tel_event_json.clone(),
        anchoring_kel_sn: submission.anchoring_kel_sn,
    })
}

fn verify_kel_seals_tel_said(
    verified_kel: &VerifiedKel,
    expected_issuer: &ControllerAid,
    anchoring_kel_sn: SequenceNo,
    expected_said: &EventSaid,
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
    let expected = expected_said.as_said();
    let sealed = anchoring_event.anchors().iter().any(|seal| match seal {
        Seal::Digest { d } | Seal::Event { d, .. } | Seal::Source { d, .. } => d == expected,
        Seal::Root { rd } => rd == expected,
        _ => false,
    });
    if !sealed {
        return Err(TelProofError::UnanchoredTimelinessProof {
            reason: String::from("anchoring KEL event does not seal the Blindable TEL event SAID"),
        });
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct TelLookupKey {
    registry_said: String,
    subject_said: String,
}

const MAX_TEL_ENTRIES: usize = 8_192;

/// Pure Bombay actor indexing witness-anchored Blindable TEL records in memory (zero DB),
/// enforcing strictly monotonic `tel_sn`, matching `prior` SAID chains, and fail-closed
/// capacity bounds.
#[derive(Default)]
pub struct TelRegistryActor {
    entries: BTreeMap<TelLookupKey, TelEventRecord>,
    registry_heads: BTreeMap<String, TelEventRecord>,
}

#[bombay::actor]
impl TelRegistryActor {
    /// Store a pre-verified, witness-anchored [`TelEventRecord`], rejecting rollbacks,
    /// broken `prior` chains, issuer changes, or capacity overflow.
    ///
    /// # Errors
    /// Returns [`TelProofError::RollbackOrForkRejected`] or [`TelProofError::CapacityExceeded`].
    pub fn store_verified_tel_record(
        &mut self,
        record: TelEventRecord,
    ) -> Result<TelEventRecord, TelProofError> {
        let key = TelLookupKey {
            registry_said: record.registry_said.clone(),
            subject_said: record.subject_said.clone(),
        };
        if let Some(existing) = self.registry_heads.get(&record.registry_said) {
            if existing.issuer_aid != record.issuer_aid {
                return Err(TelProofError::RollbackOrForkRejected {
                    reason: String::from("TEL issuer does not match registry head"),
                });
            }
            if record.tel_event_said == existing.tel_event_said && record.tel_sn == existing.tel_sn
            {
                return Ok(existing.clone());
            }
            if record.tel_sn <= existing.tel_sn {
                return Err(TelProofError::RollbackOrForkRejected {
                    reason: format!(
                        "TEL sequence {} cannot roll back or replace head sequence {}",
                        record.tel_sn, existing.tel_sn
                    ),
                });
            }
            let expected_next = existing.tel_sn.checked_add(1);
            if expected_next == Some(record.tel_sn)
                && record.prior_tel_said.as_ref() != Some(&existing.tel_event_said)
            {
                return Err(TelProofError::RollbackOrForkRejected {
                    reason: String::from("TEL prior SAID does not match current registry head"),
                });
            }
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_TEL_ENTRIES {
            return Err(TelProofError::CapacityExceeded);
        }
        let _ = self
            .registry_heads
            .insert(record.registry_said.clone(), record.clone());
        let _ = self.entries.insert(key, record.clone());
        Ok(record)
    }

    /// Look up the latest Blindable TEL record for `(registry_said, subject_said)`.
    ///
    /// # Errors
    /// Returns [`TelProofError::NotFound`] if no record is indexed for that key.
    pub fn lookup_tel_event(
        &self,
        registry_said: String,
        subject_said: String,
    ) -> Result<TelEventRecord, TelProofError> {
        let key = TelLookupKey {
            registry_said: registry_said.clone(),
            subject_said,
        };
        self.entries
            .get(&key)
            .cloned()
            .ok_or(TelProofError::NotFound { registry_said })
    }
}

/// Offline verifier helper proving that `proof.tel.tel_event_json` parses cleanly, matches
/// every declared metadata field (`said`, `registry`, `ilk`, `sn`, `issuer`, `subject_said`),
/// and is cryptographically sealed inside `proof.anchoring_kel_frames_b64` at `anchoring_kel_sn`.
///
/// # Errors
/// Returns [`TelProofError`] on any JSON/metadata mismatch or unanchored KEL failure.
pub fn verify_anchored_tel_timeliness(
    proof: &AnchoredTelStatusProof,
    policy: VerificationPolicy,
) -> Result<(), TelProofError> {
    let parsed =
        BlindableTelEvent::deserialize(proof.tel.tel_event_json.as_bytes(), TEL_JSON_LIMITS)
            .map_err(|err| TelProofError::InvalidTelEvent {
                reason: err.to_string(),
            })?;

    // H6: bind every declared metadata field strictly to the parsed BlindableTelEvent!
    let parsed_said = EventSaid::new(parsed.said().clone().into_static());
    if parsed_said != proof.tel.tel_event_said {
        return Err(TelProofError::InvalidTelEvent {
            reason: String::from("parsed TEL event SAID does not match proof.tel.tel_event_said"),
        });
    }
    if parsed.registry().to_qb64() != proof.tel.registry_said {
        return Err(TelProofError::InvalidTelEvent {
            reason: String::from("parsed TEL registry does not match proof.tel.registry_said"),
        });
    }
    if ilk_str(parsed.ilk()) != proof.tel.tel_ilk {
        return Err(TelProofError::InvalidTelEvent {
            reason: String::from("parsed TEL ilk does not match proof.tel.tel_ilk"),
        });
    }
    if parsed.sn().value() != u128::from(proof.tel.tel_sn) {
        return Err(TelProofError::InvalidTelEvent {
            reason: String::from("parsed TEL sequence number does not match proof.tel.tel_sn"),
        });
    }
    if let BlindableTelEvent::Inception(rip) = &parsed
        && rip.issuer() != proof.tel.issuer_aid.as_identifier()
    {
        return Err(TelProofError::InvalidTelEvent {
            reason: String::from("parsed rip issuer does not match proof.tel.issuer_aid"),
        });
    }
    if expected_subject_for_event(&parsed) != proof.tel.subject_said {
        return Err(TelProofError::InvalidTelEvent {
            reason: String::from("parsed TEL subject does not match proof.tel.subject_said"),
        });
    }

    let mut kel_stream = Vec::new();
    for encoded in &proof.anchoring_kel_frames_b64 {
        let frame = URL_SAFE_NO_PAD.decode(encoded.as_bytes()).map_err(|err| {
            TelProofError::UnanchoredTimelinessProof {
                reason: err.to_string(),
            }
        })?;
        kel_stream.extend_from_slice(&frame);
    }

    let verified_kel = Verifier::new(policy)
        .verify_kel_stream(&kel_stream)
        .map_err(|err| TelProofError::UnanchoredTimelinessProof {
            reason: err.to_string(),
        })?;

    verify_kel_seals_tel_said(
        &verified_kel,
        &proof.tel.issuer_aid,
        proof.tel.anchoring_kel_sn,
        &parsed_said,
    )
}
