//! The log of one credential: its issuance and its revocation.

use std::fmt;
use std::hash::{Hash, Hasher};

use keri::RegistryState;
use mnesis::{AggregateState, DomainEvent, Events, Handle, aggregate, events};
use selo_bombay::{TelCommittedRecord, TelFrameSubmission, TelIlk, TelRegistryRefusal};
use selo_core::EventSaid;
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier};
use serde::{Deserialize, Serialize};

use super::offered::{OfferedTelEvent, already_committed, anchor_contradicted, anchor_stands};
use super::stream_key::keyed_by_text;

/// Stream key of one credential's log, `<registry_said>:<credential_said>`.
///
/// Qualified Base64 has no `:`, so two different pairs never render alike.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TelCredentialAggregateId {
    registry_said: EventSaid,
    credential_said: EventSaid,
    text: String,
}

impl TelCredentialAggregateId {
    /// The key of `credential_said` in the registry `registry_said`.
    #[must_use]
    pub fn new(registry_said: EventSaid, credential_said: EventSaid) -> Self {
        let text = format!("{}:{}", registry_said.to_qb64(), credential_said.to_qb64());
        Self {
            registry_said,
            credential_said,
            text,
        }
    }

    /// The registry the credential is in.
    #[must_use]
    pub const fn registry_said(&self) -> &EventSaid {
        &self.registry_said
    }

    /// The credential this key names.
    #[must_use]
    pub const fn credential_said(&self) -> &EventSaid {
        &self.credential_said
    }
}

keyed_by_text!(TelCredentialAggregateId, text);

/// Durable event emitted by [`CredentialStatusEntity`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, DomainEvent)]
pub enum CredentialStatusEvent {
    /// The credential was issued, or its issuance stands again after the issuer recovered its
    /// log from the events committed since.
    Issued {
        /// The committed `iss` event.
        issuance: Box<TelCommittedRecord>,
    },
    /// The credential was revoked, in place of any earlier revocation the issuer recovered from.
    Revoked {
        /// The committed `rev` event.
        revocation: Box<TelCommittedRecord>,
    },
}

/// What a credential's log says of it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CredentialStatusState {
    /// No issuance is committed.
    Unissued,
    /// The credential is issued and stands.
    Issued {
        /// The committed `iss` event.
        issuance: Box<TelCommittedRecord>,
    },
    /// The credential is revoked, which is final while the key event sealing the revocation
    /// stands.
    Revoked {
        /// The committed `iss` event.
        issuance: Box<TelCommittedRecord>,
        /// The committed `rev` event.
        revocation: Box<TelCommittedRecord>,
    },
}

impl AggregateState for CredentialStatusState {
    type Event = CredentialStatusEvent;

    fn initial() -> Self {
        Self::Unissued
    }

    fn apply(self, event: &Self::Event) -> Self {
        match (self, event) {
            (_, CredentialStatusEvent::Issued { issuance }) => Self::Issued {
                issuance: issuance.clone(),
            },
            (
                Self::Issued { issuance } | Self::Revoked { issuance, .. },
                CredentialStatusEvent::Revoked { revocation },
            ) => Self::Revoked {
                issuance,
                revocation: revocation.clone(),
            },
            // The command never revokes what was not issued, so the log holds no such event.
            (Self::Unissued, CredentialStatusEvent::Revoked { .. }) => Self::Unissued,
        }
    }
}

/// Commit one `iss` or `rev` event to a credential's log.
#[derive(Clone, Debug)]
pub struct CommitCredentialFrame {
    /// The event and the key event said to seal it.
    pub submission: TelFrameSubmission,
    /// The issuer's fully witnessed log.
    pub issuer_kel: Box<VerifiedKel>,
    /// Verified state of the registry the credential is in.
    pub registry: Box<RegistryState>,
}

/// One credential's issuance and revocation.
#[aggregate(state = CredentialStatusState, error = TelRegistryRefusal, id = TelCredentialAggregateId)]
pub struct CredentialStatusEntity;

impl Handle<CommitCredentialFrame> for CredentialStatusEntity {
    fn handle(
        state: &CredentialStatusState,
        commit: CommitCredentialFrame,
    ) -> Result<Option<Events<CredentialStatusEvent>>, TelRegistryRefusal> {
        let offered = OfferedTelEvent::parse(&commit.submission.tel_frame)?;
        if commit.registry.issuer() != commit.submission.issuer.as_identifier() {
            return Err(TelRegistryRefusal::InvalidTelFrame);
        }
        match state {
            CredentialStatusState::Unissued => match offered.stated.ilk {
                TelIlk::Iss => issue(&commit, offered),
                TelIlk::Rev => Err(TelRegistryRefusal::RollbackOrFork),
                _ => Err(TelRegistryRefusal::InvalidTelFrame),
            },
            CredentialStatusState::Issued { issuance } => {
                after_issuance(&commit, offered, issuance)
            }
            CredentialStatusState::Revoked {
                issuance,
                revocation,
            } => after_revocation(&commit, offered, issuance, revocation),
        }
    }
}

type CredentialDecision = Result<Option<Events<CredentialStatusEvent>>, TelRegistryRefusal>;

fn issue(commit: &CommitCredentialFrame, offered: OfferedTelEvent<'_>) -> CredentialDecision {
    let issuance = Box::new(verified_issuance(commit, offered)?);
    Ok(Some(events![CredentialStatusEvent::Issued { issuance }]))
}

fn revoke(
    commit: &CommitCredentialFrame,
    offered: OfferedTelEvent<'_>,
    issuance: &TelCommittedRecord,
) -> CredentialDecision {
    let revocation = Box::new(verified_revocation(commit, offered, issuance)?);
    Ok(Some(events![CredentialStatusEvent::Revoked { revocation }]))
}

/// Decide `offered` for a credential whose latest event is `issuance`, or whose issuance the
/// issuer recovered from, which takes anything after it along.
///
/// An issuance whose key event no longer stands is replaced by one whose key event does. The
/// two anchors then always differ, so the replacement needs no other proof of being new.
fn after_issuance(
    commit: &CommitCredentialFrame,
    offered: OfferedTelEvent<'_>,
    issuance: &TelCommittedRecord,
) -> CredentialDecision {
    match (
        offered.stated.ilk,
        anchor_stands(&issuance.anchor, &commit.issuer_kel),
    ) {
        (TelIlk::Iss, true) => already_committed(&offered, issuance),
        (TelIlk::Iss, false) => issue(commit, offered),
        (TelIlk::Rev, true) => revoke(commit, offered, issuance),
        (TelIlk::Rev, false) => Err(TelRegistryRefusal::UnanchoredOrPendingKel),
        _ => Err(TelRegistryRefusal::InvalidTelFrame),
    }
}

/// Decide `offered` for a credential revoked by `revocation`.
///
/// A revocation the issuer recovered from is replaced by another, or cleared by offering the
/// standing issuance again.
fn after_revocation(
    commit: &CommitCredentialFrame,
    offered: OfferedTelEvent<'_>,
    issuance: &TelCommittedRecord,
    revocation: &TelCommittedRecord,
) -> CredentialDecision {
    let issuer_kel = &commit.issuer_kel;
    if !anchor_stands(&issuance.anchor, issuer_kel) {
        return after_issuance(commit, offered, issuance);
    }
    match (
        offered.stated.ilk,
        anchor_stands(&revocation.anchor, issuer_kel),
    ) {
        (TelIlk::Iss, true) => already_committed(&offered, issuance),
        (TelIlk::Rev, true) => already_committed(&offered, revocation),
        (TelIlk::Rev, false) => revoke(commit, offered, issuance),
        (TelIlk::Iss, false) => cleared(commit, &offered, issuance, revocation),
        _ => Err(TelRegistryRefusal::InvalidTelFrame),
    }
}

/// Put the standing `issuance` back in place of `revocation`, whose key event does not stand.
///
/// The issuer's log must hold another key event in its place. A log that merely ends before it
/// may be an old copy, and would undo a revocation that stands.
fn cleared(
    commit: &CommitCredentialFrame,
    offered: &OfferedTelEvent<'_>,
    issuance: &TelCommittedRecord,
    revocation: &TelCommittedRecord,
) -> CredentialDecision {
    let issuer_kel = &commit.issuer_kel;
    if !offered.is_recorded_by(issuance) {
        return Err(TelRegistryRefusal::RollbackOrFork);
    }
    let anchor = offered.sealed_by(&commit.submission, issuer_kel)?;
    if anchor != issuance.anchor || !anchor_contradicted(&revocation.anchor, issuer_kel) {
        return Err(TelRegistryRefusal::UnanchoredOrPendingKel);
    }
    Ok(Some(events![CredentialStatusEvent::Issued {
        issuance: Box::new(issuance.clone()),
    }]))
}

fn verified_issuance(
    commit: &CommitCredentialFrame,
    offered: OfferedTelEvent<'_>,
) -> Result<TelCommittedRecord, TelRegistryRefusal> {
    let frame = commit.submission.tel_frame.as_bytes();
    let anchor = offered.sealed_by(&commit.submission, &commit.issuer_kel)?;
    Verifier::new(VerificationPolicy::standard())
        .issue_credential(&commit.registry, frame, &commit.issuer_kel)
        .map(|_issued| offered.into_record(&commit.submission, anchor))
        .map_err(|_unverified| TelRegistryRefusal::InvalidTelFrame)
}

fn verified_revocation(
    commit: &CommitCredentialFrame,
    offered: OfferedTelEvent<'_>,
    issuance: &TelCommittedRecord,
) -> Result<TelCommittedRecord, TelRegistryRefusal> {
    if offered.stated.prior_tel_said.as_ref() != Some(&issuance.tel_event_said) {
        return Err(TelRegistryRefusal::RollbackOrFork);
    }
    let (registry, kel) = (&commit.registry, &commit.issuer_kel);
    let frame = commit.submission.tel_frame.as_bytes();
    let anchor = offered.sealed_by(&commit.submission, kel)?;
    let verifier = Verifier::new(VerificationPolicy::standard());
    let issued = verifier
        .issue_credential(registry, issuance.tel_frame.as_bytes(), kel)
        .map_err(|_unsealed| TelRegistryRefusal::UnanchoredOrPendingKel)?;
    verifier
        .revoke_credential(registry, &issued, frame, kel)
        .map(|_revoked| offered.into_record(&commit.submission, anchor))
        .map_err(|_unverified| TelRegistryRefusal::InvalidTelFrame)
}
