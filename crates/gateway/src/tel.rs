//! Blindable State TEL (`rip`/`upd`/`bup` + `BLID`) status registry actor and
//! witness-anchored KEL timeliness proof verification (`HLD §6` & `LLD §4.3.5`).

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use keri_codec::{Deserialize as KeriDeserialize, JsonLimits};
use keri_events::{BlindableIlk, BlindableTelEvent, KeriEvent, Seal};
use selo_core::{ControllerAid, EventSaid, SequenceNo};
use selo_verify::{VerificationPolicy, Verifier};
use serde::{Deserialize, Serialize};

const TEL_JSON_LIMITS: JsonLimits = JsonLimits::new(1024, 32);

/// Failure parsing, storing, or verifying a Blindable TEL status proof.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TelProofError {
    /// Raw TEL event JSON could not be parsed as a valid `rip`/`upd`/`bup` event.
    #[error("invalid Blindable TEL event JSON: {reason}")]
    InvalidTelEvent {
        /// Diagnostic parser failure.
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
}

/// Inbound submission registering a Blindable TEL (`rip`/`upd`/`bup`) event against its
/// issuer's anchoring KEL sequence number.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TelSubmission {
    /// Credential SAID or salted `BLID` anchor key indexed for lookup.
    pub subject_said: String,
    /// Issuer controller AID whose KEL anchors this TEL transition.
    pub issuer_aid: ControllerAid,
    /// Sequence number of the issuer's anchoring KEL event (`ixn`/`rot` carrying the seal).
    pub anchoring_kel_sn: SequenceNo,
    /// Canonical JSON bytes of the `rip`, `upd`, or `bup` Blindable TEL event.
    pub tel_event_json: String,
}

/// Stored metadata for one validated Blindable TEL event (`rip`/`upd`/`bup`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TelEventRecord {
    /// Registry SAID (`d` of `rip` or `rd` of `upd`/`bup`).
    pub registry_said: String,
    /// Credential SAID or `BLID` lookup key.
    pub subject_said: String,
    /// Issuer controller AID whose KEL anchors this TEL event.
    pub issuer_aid: ControllerAid,
    /// Blindable TEL ilk (`"rip"`, `"upd"`, or `"bup"`).
    pub tel_ilk: String,
    /// Self-addressing identifier (`d`) of the TEL event.
    pub tel_event_said: EventSaid,
    /// Registry sequence number (`n`, `0` for `rip`).
    pub tel_sn: u64,
    /// Canonical JSON of the TEL event.
    pub tel_event_json: String,
    /// Issuer KEL sequence number sealing `tel_event_said`.
    pub anchoring_kel_sn: SequenceNo,
}

/// Witness-anchored Blindable TEL status proof returned by `selo-gateway`.
///
/// Bundles the Blindable TEL event together with the issuer's anchoring KEL event fetched
/// live from the witness pool (and any detached witness receipts) so verifiers validate
/// cryptographic timeliness offline via `selo-verify` rather than trusting a bare status flag.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnchoredTelStatusProof {
    /// Validated Blindable TEL event record (`rip`/`upd`/`bup`).
    pub tel: TelEventRecord,
    /// Raw CESR frames of the issuer's KEL up through `anchoring_kel_sn` (fetched from witnesses).
    pub anchoring_kel_frames_b64: Vec<String>,
}

const fn ilk_str(ilk: BlindableIlk) -> &'static str {
    match ilk {
        BlindableIlk::Rip => "rip",
        BlindableIlk::Upd => "upd",
        BlindableIlk::Bup => "bup",
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct TelLookupKey {
    registry_said: String,
    subject_said: String,
}

const MAX_TEL_ENTRIES: usize = 8_192;

/// Pure Bombay actor indexing stateless Blindable TEL status records in memory (zero DB).
#[derive(Default)]
pub struct TelRegistryActor {
    entries: BTreeMap<TelLookupKey, TelEventRecord>,
}

#[bombay::actor]
impl TelRegistryActor {
    /// Validate `submission.tel_event_json` as a canonical `BlindableTelEvent` (`rip`/`upd`/`bup`)
    /// via `keri-codec` and index it by `(registry_said, subject_said)`.
    ///
    /// # Errors
    /// Returns [`TelProofError::InvalidTelEvent`] if the JSON is not a valid Blindable TEL event.
    pub fn record_tel_event(
        &mut self,
        submission: TelSubmission,
    ) -> Result<TelEventRecord, TelProofError> {
        let parsed =
            BlindableTelEvent::deserialize(submission.tel_event_json.as_bytes(), TEL_JSON_LIMITS)
                .map_err(|err| TelProofError::InvalidTelEvent {
                reason: err.to_string(),
            })?;
        let registry_said = parsed.registry().to_qb64();
        let tel_event_said = EventSaid::new(parsed.said().clone().into_static());
        let tel_sn = u64::try_from(parsed.sn().value()).map_err(|_overflow| {
            TelProofError::InvalidTelEvent {
                reason: String::from("TEL sequence number exceeds u64"),
            }
        })?;
        let record = TelEventRecord {
            registry_said: registry_said.clone(),
            subject_said: submission.subject_said.clone(),
            issuer_aid: submission.issuer_aid,
            tel_ilk: ilk_str(parsed.ilk()).to_owned(),
            tel_event_said,
            tel_sn,
            tel_event_json: submission.tel_event_json,
            anchoring_kel_sn: submission.anchoring_kel_sn,
        };
        let key = TelLookupKey {
            registry_said,
            subject_said: submission.subject_said,
        };
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_TEL_ENTRIES {
            let _ = self.entries.pop_first();
        }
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

/// Offline verifier helper proving that `proof`'s bundled issuer KEL stream is cryptographically
/// valid under `selo-verify` AND that the event at `anchoring_kel_sn` contains a KERI seal
/// committing to `proof.tel.tel_event_said`.
///
/// # Errors
/// Returns [`TelProofError::UnanchoredTimelinessProof`] if the KEL fails verification,
/// belongs to a different issuer, or lacks the anchoring seal at `anchoring_kel_sn`.
pub fn verify_anchored_tel_timeliness(
    proof: &AnchoredTelStatusProof,
    policy: VerificationPolicy,
) -> Result<(), TelProofError> {
    let _parsed =
        BlindableTelEvent::deserialize(proof.tel.tel_event_json.as_bytes(), TEL_JSON_LIMITS)
            .map_err(|err| TelProofError::InvalidTelEvent {
                reason: err.to_string(),
            })?;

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
    let verified_issuer = ControllerAid::new(verified_kel.state().prefix().clone().into_static())
        .map_err(|err| TelProofError::UnanchoredTimelinessProof {
        reason: err.to_string(),
    })?;
    if verified_issuer != proof.tel.issuer_aid {
        return Err(TelProofError::UnanchoredTimelinessProof {
            reason: String::from("bundled KEL prefix does not match TEL issuer AID"),
        });
    }

    let anchoring = verified_kel
        .event_at(proof.tel.anchoring_kel_sn.value())
        .ok_or_else(|| TelProofError::UnanchoredTimelinessProof {
            reason: format!(
                "bundled KEL missing anchoring event at sn {}",
                proof.tel.anchoring_kel_sn.value()
            ),
        })?;
    let anchoring_event =
        KeriEvent::deserialize(anchoring.body_bytes(), TEL_JSON_LIMITS).map_err(|err| {
            TelProofError::UnanchoredTimelinessProof {
                reason: err.to_string(),
            }
        })?;
    let expected_said = proof.tel.tel_event_said.as_said();
    let sealed = anchoring_event.anchors().iter().any(|seal| match seal {
        Seal::Digest { d } | Seal::Event { d, .. } | Seal::Source { d, .. } => d == expected_said,
        Seal::Root { rd } => rd == expected_said,
        _ => false,
    });
    if !sealed {
        return Err(TelProofError::UnanchoredTimelinessProof {
            reason: String::from("anchoring KEL event does not seal the Blindable TEL event SAID"),
        });
    }
    Ok(())
}
