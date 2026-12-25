//! The log of one registry, which also lists every frame committed in it for readers.

use std::fmt;
use std::hash::{Hash, Hasher};

use keri::{BlindableRegistryState, RegistryState};
use mnesis::{AggregateState, DomainEvent, Events, Handle, aggregate, events};
use selo_bombay::{KelAnchor, TelCommittedRecord, TelFrameSubmission, TelIlk, TelRegistryRefusal};
use selo_core::{CesrFrame, ControllerAid, EventSaid};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier};
use serde::{Deserialize, Serialize};

use super::offered::{OfferedTelEvent, OfferedTelMessage, anchor_contradicted, anchor_stands};
use super::stream_key::keyed_by_text;

/// Verify `submission` as the inception of a registry of its issuer.
pub(crate) fn verified_inception(
    submission: &TelFrameSubmission,
    issuer_kel: &VerifiedKel,
) -> Result<TelCommittedRecord, TelRegistryRefusal> {
    let offered = OfferedTelEvent::parse(&submission.tel_frame)?;
    if !matches!(offered.stated.ilk, TelIlk::Vcp | TelIlk::Rip) {
        return Err(TelRegistryRefusal::InvalidTelFrame);
    }
    let anchor = offered.sealed_by(submission, issuer_kel)?;
    let incepted = incepted_state(&submission.tel_frame, &offered, issuer_kel)?;
    let issuer = match &incepted {
        HostedRegistryState::V1(registry) => registry.issuer(),
        HostedRegistryState::Blindable(registry) => registry.issuer(),
    };
    if issuer != submission.issuer.as_identifier() {
        return Err(TelRegistryRefusal::InvalidTelFrame);
    }
    Ok(offered.into_record(submission, anchor))
}

/// The state the inception `offered`, framed as `frame`, opens under `issuer_kel`.
fn incepted_state(
    frame: &CesrFrame,
    offered: &OfferedTelEvent<'_>,
    issuer_kel: &VerifiedKel,
) -> Result<HostedRegistryState, TelRegistryRefusal> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    match &offered.message {
        OfferedTelMessage::Blindable(message) => verifier
            .incept_blindable_registry(message.body(), issuer_kel)
            .map(HostedRegistryState::Blindable),
        OfferedTelMessage::V1(_) => verifier
            .incept_credential_registry(frame.as_bytes(), issuer_kel)
            .map(HostedRegistryState::V1),
    }
    .map_err(|_unverified| TelRegistryRefusal::InvalidTelFrame)
}

/// Stream key of one registry's log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TelRegistryAggregateId {
    registry_said: EventSaid,
    qb64: String,
}

impl TelRegistryAggregateId {
    /// The registry this key names.
    #[must_use]
    pub const fn registry_said(&self) -> &EventSaid {
        &self.registry_said
    }
}

impl From<EventSaid> for TelRegistryAggregateId {
    fn from(registry_said: EventSaid) -> Self {
        let qb64 = registry_said.to_qb64();
        Self {
            registry_said,
            qb64,
        }
    }
}

keyed_by_text!(TelRegistryAggregateId, qb64);

/// Durable event emitted by [`TelRegistryEntity`].
///
/// The registry's stream holds every frame of the registry and of its credentials, so a
/// reader follows one stream version to miss none.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, DomainEvent)]
pub enum TelRegistryEvent {
    /// The registry was created by a `vcp` or `rip` event, or that event was sealed again after
    /// the issuer recovered its log from the key event that first sealed it.
    RegistryIncepted {
        /// The committed inception.
        record: Box<TelCommittedRecord>,
    },
    /// A blindable registry moved to another event, usually its next `upd` or `bup`.
    ///
    /// It may instead be the same update opened further, or, after the issuer recovered its
    /// log, an earlier event that still stands or the one replacing what followed it.
    BlindableAdvanced {
        /// The event the registry is at.
        record: Box<TelCommittedRecord>,
    },
    /// An event committed to a credential's own log was listed for readers.
    CredentialFrameIndexed {
        /// The credential the event is about.
        credential_said: EventSaid,
        /// Sequence number of the event in the credential's log.
        tel_sn: u64,
        /// The committed `iss` or `rev` event.
        record: Box<TelCommittedRecord>,
    },
}

/// Verified state of a hosted registry, by its kind.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HostedRegistryState {
    /// A `vcp` registry, whose credentials each have a log of their own.
    V1(RegistryState),
    /// A `rip` registry, which is itself the log of one credential.
    Blindable(BlindableRegistryState),
}

/// What a hub holds of one registry: its inception and its latest registry event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedTelRegistry {
    inception: TelCommittedRecord,
    head: TelCommittedRecord,
}

impl HostedTelRegistry {
    /// Controller that issues in the registry.
    #[must_use]
    pub const fn issuer(&self) -> &ControllerAid {
        &self.inception.issuer
    }

    /// The committed `vcp` or `rip` event of the registry, with the key event sealing it.
    #[must_use]
    pub const fn inception(&self) -> &TelCommittedRecord {
        &self.inception
    }

    /// The registry's `vcp` or `rip` event.
    #[must_use]
    pub const fn inception_frame(&self) -> &CesrFrame {
        &self.inception.tel_frame
    }

    /// The registry's latest event of its own. Indexed credential events do not move it.
    #[must_use]
    pub const fn head(&self) -> &TelCommittedRecord {
        &self.head
    }

    /// Verify the held inception against `issuer_kel`, giving the state it opened.
    ///
    /// The state is derived when needed, not kept, because `keri` states neither serialize nor
    /// rebuild without the issuer's log.
    ///
    /// # Errors
    /// Returns [`TelRegistryRefusal::UnanchoredOrPendingKel`] if `issuer_kel` does not seal the
    /// inception, and [`TelRegistryRefusal::Unavailable`] for a registry that has moved past it:
    /// the updates in between are not held here, and only they lead to the present state.
    pub fn verified_state(
        &self,
        issuer_kel: &VerifiedKel,
    ) -> Result<HostedRegistryState, TelRegistryRefusal> {
        if self.head.tel_sn != 0 {
            return Err(TelRegistryRefusal::Unavailable);
        }
        let inception = OfferedTelEvent::parse(self.inception_frame())?;
        incepted_state(self.inception_frame(), &inception, issuer_kel)
            .map_err(|_unsealed| TelRegistryRefusal::UnanchoredOrPendingKel)
    }
}

/// Whether a registry is hosted, and what is held of it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TelRegistryState {
    /// No inception is committed.
    Absent,
    /// The registry is hosted.
    Hosted(Box<HostedTelRegistry>),
}

impl AggregateState for TelRegistryState {
    type Event = TelRegistryEvent;

    fn initial() -> Self {
        Self::Absent
    }

    fn apply(self, event: &Self::Event) -> Self {
        match (self, event) {
            (Self::Absent | Self::Hosted(_), TelRegistryEvent::RegistryIncepted { record }) => {
                Self::Hosted(Box::new(HostedTelRegistry {
                    inception: record.as_ref().clone(),
                    head: record.as_ref().clone(),
                }))
            }
            (Self::Hosted(mut hosted), TelRegistryEvent::BlindableAdvanced { record }) => {
                hosted.head = record.as_ref().clone();
                Self::Hosted(hosted)
            }
            // An indexed credential event changes no registry state, and the commands emit no
            // other pair.
            (
                standing @ (Self::Absent | Self::Hosted(_)),
                TelRegistryEvent::BlindableAdvanced { .. }
                | TelRegistryEvent::CredentialFrameIndexed { .. },
            ) => standing,
        }
    }
}

/// Create a registry from its `vcp` or `rip` event.
#[derive(Clone, Debug)]
pub struct InceptTelRegistry {
    /// The event and the key event said to seal it.
    pub submission: TelFrameSubmission,
    /// The issuer's fully witnessed log.
    pub issuer_kel: Box<VerifiedKel>,
}

/// Where the log of a blindable registry breaks off once its issuer recovered from key events
/// that sealed the rest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindableRecoveryBase {
    /// The last event of the registry whose key event, and that of every event before it,
    /// still stands.
    pub surviving: TelCommittedRecord,
    /// The key event that sealed the event right after it, which no longer stands.
    pub first_orphan_anchor: KelAnchor,
}

/// Move a blindable registry to its next `upd` or `bup` event, or back to an earlier event its
/// issuer recovered to, which may be its `rip`.
///
/// The registry's state holds its latest event alone. Whoever asks reads the rest from the
/// registry's stream when the issuer recovered from the key event sealing that latest event.
#[derive(Clone, Debug)]
pub struct AdvanceBlindableRegistry {
    /// The event and the key event said to seal it.
    pub submission: TelFrameSubmission,
    /// The issuer's fully witnessed log.
    pub issuer_kel: Box<VerifiedKel>,
    /// The latest event `recovery_base` was read for, if it was.
    pub expected_head_said: Option<EventSaid>,
    /// Where the registry can continue from, if its latest event no longer stands.
    pub recovery_base: Option<Box<BlindableRecoveryBase>>,
}

/// List an event already committed to a credential's own log for readers of the registry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexCredentialFrame {
    /// The credential the event is about.
    pub credential_said: EventSaid,
    /// The committed `iss` or `rev` event.
    pub record: Box<TelCommittedRecord>,
}

/// One registry, and the index of every frame committed in it.
#[aggregate(state = TelRegistryState, error = TelRegistryRefusal, id = TelRegistryAggregateId)]
pub struct TelRegistryEntity;

impl Handle<InceptTelRegistry> for TelRegistryEntity {
    fn handle(
        state: &TelRegistryState,
        inception: InceptTelRegistry,
    ) -> Result<Option<Events<TelRegistryEvent>>, TelRegistryRefusal> {
        let submission = &inception.submission;
        match state {
            TelRegistryState::Absent => {
                let record = verified_inception(submission, &inception.issuer_kel)?;
                Ok(Some(events![TelRegistryEvent::RegistryIncepted {
                    record: Box::new(record),
                }]))
            }
            TelRegistryState::Hosted(existing) => reincepted(&inception, existing),
        }
    }
}

/// Decide an inception offered for the registry `existing`.
///
/// One whose seal stands is only ever repeated. One the issuer recovered from is committed anew
/// under its new seal, and the registry starts over: whatever followed it went with it.
fn reincepted(
    inception: &InceptTelRegistry,
    existing: &HostedTelRegistry,
) -> Result<Option<Events<TelRegistryEvent>>, TelRegistryRefusal> {
    let (submission, issuer_kel) = (&inception.submission, &inception.issuer_kel);
    let held = existing.inception();
    if anchor_stands(&held.anchor, issuer_kel) {
        let offered = OfferedTelEvent::parse(&submission.tel_frame)?;
        let repeats = offered.stated.tel_event_said == held.tel_event_said
            && offered.sealed_by(submission, issuer_kel).is_ok();
        return if repeats {
            Ok(None)
        } else {
            Err(TelRegistryRefusal::RollbackOrFork)
        };
    }
    let record = verified_inception(submission, issuer_kel)?;
    if record.registry_said != existing.head().registry_said {
        return Err(TelRegistryRefusal::RollbackOrFork);
    }
    // A log merely behind the held inception's seal must neither move that seal back nor wipe
    // what followed it.
    if !anchor_contradicted(&held.anchor, issuer_kel) {
        return Err(TelRegistryRefusal::UnanchoredOrPendingKel);
    }
    Ok(Some(events![TelRegistryEvent::RegistryIncepted {
        record: Box::new(record),
    }]))
}

impl Handle<AdvanceBlindableRegistry> for TelRegistryEntity {
    fn handle(
        state: &TelRegistryState,
        advance: AdvanceBlindableRegistry,
    ) -> Result<Option<Events<TelRegistryEvent>>, TelRegistryRefusal> {
        let submission = &advance.submission;
        let TelRegistryState::Hosted(hosted) = state else {
            return Err(TelRegistryRefusal::RollbackOrFork);
        };
        let head = hosted.head();
        let offered = OfferedTelEvent::parse(&submission.tel_frame)?;
        if !matches!(head.ilk, TelIlk::Rip | TelIlk::Upd | TelIlk::Bup)
            || !matches!(offered.stated.ilk, TelIlk::Rip | TelIlk::Upd | TelIlk::Bup)
            || hosted.issuer() != &submission.issuer
            || offered.stated.registry_said != head.registry_said
        {
            return Err(TelRegistryRefusal::InvalidTelFrame);
        }
        if advance
            .expected_head_said
            .as_ref()
            .is_some_and(|expected| expected != &head.tel_event_said)
        {
            return Err(TelRegistryRefusal::Unavailable);
        }
        let record = if anchor_stands(&head.anchor, &advance.issuer_kel) {
            advanced_from(&advance, offered, head)?
        } else {
            Some(recovered_from(&advance, offered, hosted)?)
        };
        Ok(record.map(|record| {
            events![TelRegistryEvent::BlindableAdvanced {
                record: Box::new(record),
            }]
        }))
    }
}

/// The record of `offered` as the event after `head`, whose key event stands, or of `head`
/// opened further. `None` if it adds nothing to `head`. An inception never moves a registry on.
fn advanced_from(
    advance: &AdvanceBlindableRegistry,
    offered: OfferedTelEvent<'_>,
    head: &TelCommittedRecord,
) -> Result<Option<TelCommittedRecord>, TelRegistryRefusal> {
    if offered.stated.ilk == TelIlk::Rip {
        return Err(TelRegistryRefusal::InvalidTelFrame);
    }
    if offered.is_recorded_by(head) {
        if !offered.opens_further(head)? {
            return Ok(None);
        }
    } else if !offered.follows(head) {
        return Err(TelRegistryRefusal::RollbackOrFork);
    }
    let anchor = offered.sealed_by(&advance.submission, &advance.issuer_kel)?;
    Ok(Some(offered.into_record(&advance.submission, anchor)))
}

/// The record a registry whose latest event no longer stands continues with: its last surviving
/// event, or `offered` as the event after that one.
///
/// Going back to the surviving event needs proof that the issuer's log diverged from what
/// followed, because a copy of the log that is merely behind looks the same. Going on needs
/// none: `offered` is sealed by a key event that stands, which the one it replaces is not.
fn recovered_from(
    advance: &AdvanceBlindableRegistry,
    offered: OfferedTelEvent<'_>,
    hosted: &HostedTelRegistry,
) -> Result<TelCommittedRecord, TelRegistryRefusal> {
    let (submission, issuer_kel) = (&advance.submission, &advance.issuer_kel);
    let base = advance
        .recovery_base
        .as_deref()
        .filter(|base| breaks_off_at(hosted, base, issuer_kel))
        .ok_or(TelRegistryRefusal::UnanchoredOrPendingKel)?;
    let diverged = anchor_contradicted(&base.first_orphan_anchor, issuer_kel);
    let restores = offered.is_recorded_by(&base.surviving);
    if !restores && !offered.follows(&base.surviving) {
        // An inception only ever goes back, so a log that may be merely behind settles nothing.
        return Err(if offered.stated.ilk == TelIlk::Rip && !diverged {
            TelRegistryRefusal::UnanchoredOrPendingKel
        } else {
            TelRegistryRefusal::RollbackOrFork
        });
    }
    let anchor = offered.sealed_by(submission, issuer_kel)?;
    if restores {
        if !diverged {
            return Err(TelRegistryRefusal::UnanchoredOrPendingKel);
        }
        // Anyone may offer the surviving event, and must not blind again what was opened.
        if !offered.opens_further(&base.surviving)? {
            return Ok(base.surviving.clone());
        }
    }
    Ok(offered.into_record(submission, anchor))
}

/// Whether `base` is where the log of `hosted` breaks off under `issuer_kel`, as far as the
/// two records show. That every event before `base.surviving` stands is for whoever read them.
fn breaks_off_at(
    hosted: &HostedTelRegistry,
    base: &BlindableRecoveryBase,
    issuer_kel: &VerifiedKel,
) -> bool {
    let surviving = &base.surviving;
    surviving.registry_said == hosted.head().registry_said
        && surviving.issuer == *hosted.issuer()
        && !anchor_stands(&base.first_orphan_anchor, issuer_kel)
        && OfferedTelEvent::parse(&surviving.tel_frame).is_ok_and(|event| {
            event.is_recorded_by(surviving)
                && event
                    .sealed_at(&surviving.issuer, surviving.anchor.sn, issuer_kel)
                    .is_ok_and(|anchor| anchor == surviving.anchor)
        })
}

impl Handle<IndexCredentialFrame> for TelRegistryEntity {
    /// The state cannot tell a frame already listed, since listing changes none of it. Whoever
    /// asks repeats a listing under the same command identity, and the store runs it once.
    fn handle(
        state: &TelRegistryState,
        index: IndexCredentialFrame,
    ) -> Result<Option<Events<TelRegistryEvent>>, TelRegistryRefusal> {
        let TelRegistryState::Hosted(hosted) = state else {
            return Err(TelRegistryRefusal::NotFound);
        };
        let record = index.record;
        if record.registry_said != hosted.head().registry_said
            || record.subject_said != index.credential_said
        {
            return Err(TelRegistryRefusal::InvalidTelFrame);
        }
        Ok(Some(events![TelRegistryEvent::CredentialFrameIndexed {
            credential_said: index.credential_said,
            tel_sn: record.tel_sn,
            record,
        }]))
    }
}
