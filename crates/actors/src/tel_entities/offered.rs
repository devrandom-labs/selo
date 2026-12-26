//! One submitted transaction event, parsed and checked against the key event said to seal it.

use cesr::core::primitives::{Number, Siger};
use cesr::core::version::CesrVersion;
use keri::{Authority, Establishment};
use keri_codec::{BlindableTelMessage, TelMessage, TelSource};
use keri_events::{
    BlindableTelEvent, ConfigTrait, Identifier, KeriEvent, RegistryInception, Said, Seal, TelEvent,
    ThresholdVerdict, TransactionDisclosure,
};
use mnesis::{DomainEvent, Events};
use selo_bombay::{KelAnchor, TelCommittedRecord, TelFrameSubmission, TelIlk, TelRegistryRefusal};
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use selo_verify::{
    DEFAULT_CESR_FRAME_LIMITS, EventCoordinate, REVOKED_STATE, VerifiedEvent, VerifiedKel,
    opens_blindable_tel_frame, verified_attached_openings,
};

/// What a transaction event says of itself.
pub(crate) struct StatedTelEvent {
    /// Kind of the event.
    pub(crate) ilk: TelIlk,
    /// Registry the event names.
    pub(crate) registry_said: EventSaid,
    /// Credential the event is about, or the registry itself. The issuer seals the event under
    /// this identifier.
    pub(crate) subject_said: EventSaid,
    /// Sequence number of the event in its own log.
    pub(crate) tel_sn: u64,
    /// SAID of the event.
    pub(crate) tel_event_said: EventSaid,
    /// SAID of the event before it.
    pub(crate) prior_tel_said: Option<EventSaid>,
    /// When the event says it revoked its subject, if it does.
    pub(crate) revoked_at_dt: Option<String>,
    /// What a blindable update lets a reader name its state by: the credential disclosed in its
    /// body or by an attached opening, and the commitment its body states or an opening opens.
    pub(crate) disclosed: Vec<EventSaid>,
}

impl StatedTelEvent {
    fn named(
        ilk: TelIlk,
        registry: &Said<'_>,
        subject: &Said<'_>,
        sn: Number,
        event_said: &Said<'_>,
    ) -> Result<Self, TelRegistryRefusal> {
        Ok(Self {
            ilk,
            registry_said: branded(registry),
            subject_said: branded(subject),
            tel_sn: u64::try_from(sn.value())
                .map_err(|_past_range| TelRegistryRefusal::InvalidTelFrame)?,
            tel_event_said: branded(event_said),
            prior_tel_said: None,
            revoked_at_dt: None,
            disclosed: Vec::new(),
        })
    }

    /// What `event` says, if it belongs to a registry without backers.
    fn of_v1(event: &TelEvent<'_>) -> Result<Self, TelRegistryRefusal> {
        let named = |ilk, registry: &Said<'_>, subject: &Said<'_>| {
            Self::named(ilk, registry, subject, event.sn(), event.said())
        };
        match event {
            TelEvent::RegistryInception(vcp) if is_backerless(vcp) => {
                named(TelIlk::Vcp, vcp.said(), vcp.said())
            }
            TelEvent::Issue(iss) => named(TelIlk::Iss, iss.registry_said(), iss.credential_said()),
            TelEvent::Revoke(rev) => Ok(Self {
                prior_tel_said: Some(branded(rev.prior())),
                revoked_at_dt: Some(rev.datetime().to_owned()),
                ..named(TelIlk::Rev, rev.registry_said(), rev.credential_said())?
            }),
            TelEvent::RegistryInception(_)
            | TelEvent::RegistryRotation(_)
            | TelEvent::BackedIssue(_)
            | TelEvent::BackedRevoke(_) => Err(TelRegistryRefusal::UnsupportedTelIlk),
        }
    }

    /// What the event of `message` says, with what the openings attached to it disclose. Every
    /// opening must open this event.
    fn of_blindable(message: &BlindableTelMessage<'_>) -> Result<Self, TelRegistryRefusal> {
        let event = message.event();
        let named = |ilk| {
            let registry = event.registry();
            Self::named(ilk, registry, registry, event.sn(), event.said())
        };
        let openings = verified_attached_openings(message)
            .map_err(|_unopened| TelRegistryRefusal::InvalidTelFrame)?;
        let (stated, opens_this_event) = match event {
            BlindableTelEvent::Inception(_) => (named(TelIlk::Rip)?, openings.is_empty()),
            BlindableTelEvent::BlindedUpdate(bup) => {
                let revoked = openings
                    .iter()
                    .any(|opening| withdraws(&opening.block.disclosure));
                let stated = Self {
                    prior_tel_said: Some(branded(&bup.header().prior)),
                    revoked_at_dt: revoked.then(|| bup.header().datetime.to_string()),
                    disclosed: openings
                        .iter()
                        .filter_map(|opening| opening.block.disclosure.acdc.as_ref())
                        .chain([bup.blid()])
                        .map(branded)
                        .collect(),
                    ..named(TelIlk::Bup)?
                };
                let opened = openings.iter().all(|opening| opening.blid == *bup.blid());
                (stated, opened)
            }
            BlindableTelEvent::Update(upd) => {
                let disclosure = upd.disclosure();
                let stated = Self {
                    prior_tel_said: Some(branded(&upd.header().prior)),
                    revoked_at_dt: withdraws(disclosure).then(|| upd.header().datetime.to_string()),
                    disclosed: disclosure
                        .acdc
                        .iter()
                        .chain(openings.iter().map(|opening| &opening.blid))
                        .map(branded)
                        .collect(),
                    ..named(TelIlk::Upd)?
                };
                let opened = openings
                    .iter()
                    .all(|opening| opening.block.disclosure == *disclosure);
                (stated, opened)
            }
        };
        if opens_this_event {
            Ok(stated)
        } else {
            Err(TelRegistryRefusal::InvalidTelFrame)
        }
    }
}

/// The parsed message of a transaction event, by the kind of its registry.
pub(super) enum OfferedTelMessage<'f> {
    /// An event of a `vcp` registry.
    V1(Box<TelMessage<'f>>),
    /// An event of a `rip` registry.
    Blindable(Box<BlindableTelMessage<'f>>),
}

impl OfferedTelMessage<'_> {
    const fn source(&self) -> Option<&TelSource<'_>> {
        match self {
            Self::V1(message) => message.source(),
            Self::Blindable(message) => message.source(),
        }
    }

    /// Whether what is attached to the event agrees with `sealing`, the key event that seals it.
    ///
    /// The attachments add no authority: the event stands on its seal. One that contradicts the
    /// seal is still refused, so that no reader is served it. A V1 event must name its key
    /// event, because its readers look the seal up by that name alone.
    fn agrees_with(&self, sealing: &KeriEvent<'_>, issuer_kel: &VerifiedKel) -> bool {
        let sn = sealing.sn().value();
        let sourced = self
            .source()
            .map(|source| source.sn().value() == sn && source.said() == sealing.said());
        match self {
            Self::V1(message) => {
                sourced == Some(true)
                    && message.backer_sigs().is_empty()
                    && signed_under_authority_at(message.body(), message.sigs(), issuer_kel, sn)
            }
            Self::Blindable(message) => {
                sourced != Some(false)
                    && signed_under_authority_at(message.body(), message.sigs(), issuer_kel, sn)
            }
        }
    }
}

/// A submitted event parsed and checked as far as its own frame allows.
///
/// Nothing here is proven of the issuer: that is what [`OfferedTelEvent::sealed_by`] checks.
pub(crate) struct OfferedTelEvent<'f> {
    /// What the event says.
    pub(crate) stated: StatedTelEvent,
    pub(super) message: OfferedTelMessage<'f>,
}

impl<'f> OfferedTelEvent<'f> {
    /// Parse `frame` as exactly one transaction event.
    pub(crate) fn parse(frame: &'f CesrFrame) -> Result<Self, TelRegistryRefusal> {
        let bytes = frame.as_bytes();
        let limits = DEFAULT_CESR_FRAME_LIMITS;
        if opens_blindable_tel_frame(bytes) {
            match BlindableTelMessage::parse_with_genus(bytes, limits, CesrVersion::V2) {
                Ok((message, [])) => Ok(Self {
                    stated: StatedTelEvent::of_blindable(&message)?,
                    message: OfferedTelMessage::Blindable(Box::new(message)),
                }),
                Ok(_) | Err(_) => Err(TelRegistryRefusal::InvalidTelFrame),
            }
        } else {
            match TelMessage::parse_with_genus(bytes, limits, CesrVersion::V1) {
                Ok((message, [])) => Ok(Self {
                    stated: StatedTelEvent::of_v1(message.event())?,
                    message: OfferedTelMessage::V1(Box::new(message)),
                }),
                Ok(_) | Err(_) => Err(TelRegistryRefusal::InvalidTelFrame),
            }
        }
    }

    /// The key event of `issuer_kel` that `submission` says seals this event.
    pub(crate) fn sealed_by(
        &self,
        submission: &TelFrameSubmission,
        issuer_kel: &VerifiedKel,
    ) -> Result<KelAnchor, TelRegistryRefusal> {
        self.sealed_at(&submission.issuer, submission.anchoring_kel_sn, issuer_kel)
    }

    /// The key event at `sn` of `issuer_kel`, the log of `issuer`, if it seals this event.
    ///
    /// A source couple attached to the event must name that same key event, and signatures
    /// attached to it are checked under the keys in force there.
    pub(super) fn sealed_at(
        &self,
        issuer: &ControllerAid,
        sn: SequenceNo,
        issuer_kel: &VerifiedKel,
    ) -> Result<KelAnchor, TelRegistryRefusal> {
        if issuer_kel.state().prefix() != issuer.as_identifier() {
            return Err(TelRegistryRefusal::InvalidTelFrame);
        }
        let sealing = issuer_kel
            .event_at(sn.value())
            .map(VerifiedEvent::event)
            .filter(|event| self.is_sealed_in(event))
            .ok_or(TelRegistryRefusal::UnanchoredOrPendingKel)?;
        if !self.message.agrees_with(sealing, issuer_kel) {
            return Err(TelRegistryRefusal::InvalidTelFrame);
        }
        Ok(KelAnchor {
            issuer: issuer.clone(),
            sn,
            event_said: branded(sealing.said()),
        })
    }

    fn is_sealed_in(&self, event: &KeriEvent<'_>) -> bool {
        event.anchors().iter().any(|seal| {
            matches!(
                seal,
                Seal::Event { i: Identifier::SelfAddressing(log), s, d }
                    if log == self.stated.subject_said.as_said()
                        && s.value() == u128::from(self.stated.tel_sn)
                        && d == self.stated.tel_event_said.as_said()
            )
        })
    }

    /// Whether this is the event `record` holds.
    pub(crate) fn is_recorded_by(&self, record: &TelCommittedRecord) -> bool {
        record.tel_sn == self.stated.tel_sn && record.tel_event_said == self.stated.tel_event_said
    }

    /// Whether this event comes right after the one `record` holds in the same log.
    pub(super) fn follows(&self, record: &TelCommittedRecord) -> bool {
        record.tel_sn.checked_add(1) == Some(self.stated.tel_sn)
            && self.stated.prior_tel_said.as_ref() == Some(&record.tel_event_said)
    }

    /// Whether this copy of a blinded update is opened further than the one `record` holds.
    ///
    /// The caller already knows that `record` holds this same event, by
    /// [`OfferedTelEvent::is_recorded_by`]: that is not checked again here.
    ///
    /// Only an opening of a blinded update counts. The issuer sealed the commitment it hashes
    /// to, so nobody else can make one, and once opened there is nothing left to add. An opening
    /// attached to a disclosed update hashes to a commitment nobody sealed: anyone could make
    /// another for every call.
    pub(crate) fn opens_further(
        &self,
        record: &TelCommittedRecord,
    ) -> Result<bool, TelRegistryRefusal> {
        if self.stated.ilk != TelIlk::Bup {
            return Ok(false);
        }
        let held = OfferedTelEvent::parse(&record.tel_frame)?.stated;
        let reveals_revocation =
            self.stated.revoked_at_dt.is_some() && held.revoked_at_dt.is_none();
        Ok(reveals_revocation
            || self
                .stated
                .disclosed
                .iter()
                .any(|disclosed| !held.disclosed.contains(disclosed)))
    }

    pub(super) fn into_record(
        self,
        submission: &TelFrameSubmission,
        anchor: KelAnchor,
    ) -> TelCommittedRecord {
        let stated = self.stated;
        TelCommittedRecord {
            registry_said: stated.registry_said,
            subject_said: stated.subject_said,
            issuer: submission.issuer.clone(),
            ilk: stated.ilk,
            tel_sn: stated.tel_sn,
            tel_event_said: stated.tel_event_said,
            prior_tel_said: stated.prior_tel_said,
            tel_frame: submission.tel_frame.clone(),
            anchor,
        }
    }
}

fn branded(said: &Said<'_>) -> EventSaid {
    EventSaid::new(said.clone().into_static())
}

/// Whether `vcp` opens a registry that has no backers and never can.
fn is_backerless(vcp: &RegistryInception<'_>) -> bool {
    vcp.backers().is_empty() && vcp.config().contains(&ConfigTrait::NoBackers)
}

/// Whether `disclosure` withdraws its credential.
fn withdraws(disclosure: &TransactionDisclosure<'_>) -> bool {
    disclosure
        .state
        .as_ref()
        .is_some_and(|state| state.as_str() == REVOKED_STATE)
}

/// Whether `signatures`, if there are any, are together a full signing of `body` by the
/// issuer's keys in force at the key event `sn`: each verifies, no key signed twice, and the
/// signing threshold is met.
fn signed_under_authority_at(
    body: &[u8],
    signatures: &[Siger<'_>],
    issuer_kel: &VerifiedKel,
    sn: u128,
) -> bool {
    if signatures.is_empty() {
        return true;
    }
    issuer_kel
        .events()
        .iter()
        .rev()
        .map(VerifiedEvent::event)
        .filter(|event| event.sn().value() <= sn)
        .find_map(established_authority)
        .filter(|authority| authority.well_formed().is_ok())
        .and_then(|authority| authority.verify_partial(body, signatures).ok())
        .is_some_and(|verified| {
            verified.verdict() == ThresholdVerdict::Satisfied
                && verified.sigs().len() == signatures.len()
                && usize::try_from(verified.verified_indices().count()) == Ok(signatures.len())
        })
}

fn established_authority<'k>(event: &'k KeriEvent<'static>) -> Option<Authority<'k>> {
    match event {
        KeriEvent::Inception(icp) => Some(icp.authority()),
        KeriEvent::DelegatedInception(dip) => Some(dip.inception().authority()),
        KeriEvent::Rotation(rot) => Some(rot.authority()),
        KeriEvent::DelegatedRotation(drt) => Some(drt.rotation().authority()),
        KeriEvent::Interaction(_) => None,
    }
}

/// The coordinate an issuer seals the event `said`, at `tel_sn` of the log `subject`, under.
pub(crate) fn sealed_coordinate(
    subject: &EventSaid,
    tel_sn: u64,
    said: &EventSaid,
) -> EventCoordinate {
    EventCoordinate::from_seal(
        &Identifier::SelfAddressing(subject.as_said().clone()),
        Number::new(u128::from(tel_sn)),
        said.as_said(),
    )
}

/// Whether `issuer_kel` still holds the key event `anchor` names.
///
/// A recovery rotation can supersede the key event that sealed a committed event, and the
/// event is then no longer the issuer's.
pub(crate) fn anchor_stands(anchor: &KelAnchor, issuer_kel: &VerifiedKel) -> bool {
    issuer_kel
        .event_at(anchor.sn.value())
        .is_some_and(|held| held.event().said() == anchor.event_said.as_said())
}

/// Whether `issuer_kel` holds another key event where `anchor` names one.
///
/// An anchor that neither stands nor is contradicted lies past the end of the log: the log may
/// have been recovered, or this copy of it may merely be behind.
pub(crate) fn anchor_contradicted(anchor: &KelAnchor, issuer_kel: &VerifiedKel) -> bool {
    issuer_kel
        .event_at(anchor.sn.value())
        .is_some_and(|held| held.event().said() != anchor.event_said.as_said())
}

/// Accept `offered` as a repeat of `record`, or refuse it as a conflict with it.
pub(super) fn already_committed<Event: DomainEvent>(
    offered: &OfferedTelEvent<'_>,
    record: &TelCommittedRecord,
) -> Result<Option<Events<Event>>, TelRegistryRefusal> {
    if offered.is_recorded_by(record) {
        Ok(None)
    } else {
        Err(TelRegistryRefusal::RollbackOrFork)
    }
}
