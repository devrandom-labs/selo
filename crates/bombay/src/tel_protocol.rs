//! Typed call, reply, and refusal contracts of the transaction event log registry protocol.
//!
//! One vocabulary serves both kinds of registry: the backerless `vcp`/`iss`/`rev` logs, where
//! each credential has a log of its own under a registry, and the blindable `rip`/`upd`/`bup`
//! logs, where the registry is the credential's log. A committed event always travels with the
//! key event that anchors it, so a reader checks it against the issuer's log without asking
//! the hub to be believed.

use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use serde::{Deserialize, Serialize};

use crate::wire::{FrameBatch, TelRangeLimit};

/// Kind of a transaction event.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TelIlk {
    /// Inception of a registry of per-credential logs.
    Vcp,
    /// Issuance of a credential.
    Iss,
    /// Revocation of a credential.
    Rev,
    /// Issuance of a credential in a registry with backers.
    Bis,
    /// Revocation of a credential in a registry with backers.
    Brv,
    /// Inception of a blindable registry.
    Rip,
    /// Update of a blindable registry with its state disclosed.
    Upd,
    /// Update of a blindable registry with its state blinded.
    Bup,
}

/// The key event of the issuer that seals a transaction event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KelAnchor {
    /// Controller whose log holds the key event.
    pub issuer: ControllerAid,
    /// Sequence number of the key event.
    pub sn: SequenceNo,
    /// SAID of the key event.
    pub event_said: EventSaid,
}

/// One transaction event offered to a registry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelFrameSubmission {
    /// Controller that issued the event.
    pub issuer: ControllerAid,
    /// Sequence number of the key event that seals it.
    pub anchoring_kel_sn: SequenceNo,
    /// The transaction event with its attachments.
    pub tel_frame: CesrFrame,
}

/// One transaction event a registry committed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelCommittedRecord {
    /// Registry the event belongs to.
    pub registry_said: EventSaid,
    /// Credential the event is about, or the registry itself for a registry event.
    pub subject_said: EventSaid,
    /// Controller that issued the event.
    pub issuer: ControllerAid,
    /// Kind of the event.
    pub ilk: TelIlk,
    /// Sequence number of the event in its own log.
    pub tel_sn: u64,
    /// SAID of the event.
    pub tel_event_said: EventSaid,
    /// SAID of the event before it, or `None` for an inception.
    pub prior_tel_said: Option<EventSaid>,
    /// The event as it was submitted.
    pub tel_frame: CesrFrame,
    /// The key event that seals it.
    pub anchor: KelAnchor,
}

/// Read-only request for the latest status of one credential or registry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelStatusQuery {
    /// Registry the subject is in.
    pub registry_said: EventSaid,
    /// Credential asked about, or the registry itself.
    pub subject_said: EventSaid,
}

/// The latest status of one subject, with every frame a reader needs to check it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelStatusAnswer {
    /// Latest committed event of the subject.
    pub head: TelCommittedRecord,
    /// Inception of the subject's registry.
    pub registry_inception_frame: CesrFrame,
    /// Issuance of the credential, when `head` is a later event of it.
    pub issuance_frame: Option<CesrFrame>,
    /// The key event that seals `head`.
    pub anchor: KelAnchor,
}

/// How far a reader has followed a registry's stream of committed events.
///
/// Zero is before the first event.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelStreamCursor {
    /// Stream version of the last event the reader has.
    pub after_stream_version: u64,
}

/// Read-only request for a run of one registry's committed events.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelCesrRangeQuery {
    /// Registry whose stream is read.
    pub registry_said: EventSaid,
    /// How far the reader already is.
    pub cursor: TelStreamCursor,
    /// Most events to return.
    pub limit: TelRangeLimit,
}

/// Whether a TEL range reply reached the end of the registry's stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TelRangeCompleteness {
    /// The reply ends at the latest committed event.
    Complete,
    /// More events follow; query again from `resume_cursor`.
    More {
        /// Where the next query continues.
        resume_cursor: TelStreamCursor,
    },
}

/// A TEL range reply that would stall the reader following it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TelRangeError {
    /// The reply carries no event yet claims more follow.
    #[error("a TEL range with no frames claims more events follow")]
    EmptyRangeClaimsMore,
    /// The reply resumes at or before the version it was asked after.
    #[error("a TEL range asked after stream version {asked_after} resumes at {resume_after}")]
    DidNotAdvance {
        /// Stream version the query asked after.
        asked_after: u64,
        /// Stream version the reply says to continue after.
        resume_after: u64,
    },
}

/// Committed transaction events of one registry, in stream order.
///
/// A range that says more events follow always carries at least one event, on construction and
/// on decode, and [`TelCesrRange::next_query`] refuses a reply that does not move past the
/// query it answers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "TelCesrRangeWire")]
pub struct TelCesrRange {
    frames: FrameBatch,
    completeness: TelRangeCompleteness,
}

/// Wire form of [`TelCesrRange`] before its invariant is checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename = "TelCesrRange")]
struct TelCesrRangeWire {
    frames: FrameBatch,
    completeness: TelRangeCompleteness,
}

impl TryFrom<TelCesrRangeWire> for TelCesrRange {
    type Error = TelRangeError;

    fn try_from(wire: TelCesrRangeWire) -> Result<Self, Self::Error> {
        Self::new(wire.frames, wire.completeness)
    }
}

impl TelCesrRange {
    /// Pair `frames` with whether the stream continues past them.
    ///
    /// # Errors
    /// Returns [`TelRangeError::EmptyRangeClaimsMore`] for no frames with
    /// [`TelRangeCompleteness::More`].
    pub fn new(
        frames: FrameBatch,
        completeness: TelRangeCompleteness,
    ) -> Result<Self, TelRangeError> {
        if frames.frames().is_empty() && matches!(completeness, TelRangeCompleteness::More { .. }) {
            return Err(TelRangeError::EmptyRangeClaimsMore);
        }
        Ok(Self {
            frames,
            completeness,
        })
    }

    /// The events, each framed with its attachments.
    #[must_use]
    pub const fn frames(&self) -> &FrameBatch {
        &self.frames
    }

    /// Take the events, each framed with its attachments.
    #[must_use]
    pub fn into_frames(self) -> FrameBatch {
        self.frames
    }

    /// Whether the stream continues past this reply.
    #[must_use]
    pub const fn completeness(&self) -> TelRangeCompleteness {
        self.completeness
    }

    /// The query that continues after this reply to `asked`, or `None` once the stream is
    /// complete.
    ///
    /// # Errors
    /// Returns [`TelRangeError::DidNotAdvance`] if the reply resumes at or before
    /// `asked.cursor`.
    pub fn next_query(
        &self,
        asked: &TelCesrRangeQuery,
    ) -> Result<Option<TelCesrRangeQuery>, TelRangeError> {
        match self.completeness {
            TelRangeCompleteness::Complete => Ok(None),
            TelRangeCompleteness::More { resume_cursor } if resume_cursor > asked.cursor => {
                Ok(Some(TelCesrRangeQuery {
                    registry_said: asked.registry_said.clone(),
                    cursor: resume_cursor,
                    limit: asked.limit,
                }))
            }
            TelRangeCompleteness::More { resume_cursor } => Err(TelRangeError::DidNotAdvance {
                asked_after: asked.cursor.after_stream_version,
                resume_after: resume_cursor.after_stream_version,
            }),
        }
    }
}

/// Why a registry refused a call.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, thiserror::Error)]
pub enum TelRegistryRefusal {
    /// The registry does not serve this kind of transaction event.
    #[error("unsupported TEL event ilk")]
    UnsupportedTelIlk,
    /// The frame is not a valid transaction event of the issuer named in the call.
    #[error("invalid TEL frame or cryptographic binding")]
    InvalidTelFrame,
    /// The event does not follow the latest committed one.
    #[error("TEL transition rolled back, forked, or violated sequence order")]
    RollbackOrFork,
    /// The issuer's fully witnessed log does not hold the key event that seals the event.
    #[error("anchoring KEL event missing, unverified, or pending witness tail")]
    UnanchoredOrPendingKel,
    /// The issuer sealed a later event about the subject than the registry holds.
    #[error("queried TEL subject was superseded by sequence {head_sn} ({head_said})")]
    Superseded {
        /// Sequence number of the later event.
        head_sn: u64,
        /// SAID of the later event.
        head_said: EventSaid,
    },
    /// Nothing is committed under the queried identifiers.
    #[error("TEL registry or credential status not found")]
    NotFound,
    /// The issuer has created as many registries as the hub hosts for one issuer.
    #[error("issuer TEL registry creation quota exceeded")]
    QuotaExceeded,
    /// The commit outcome is unknown; submitting the same frame again is safe.
    #[error("TEL commit outcome is uncertain; retrying is safe")]
    CommitUncertain,
    /// The registry cannot serve the call right now.
    #[error("TEL registry service is unavailable")]
    Unavailable,
}
