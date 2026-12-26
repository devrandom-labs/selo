//! Transaction event logs presented together, in any order, and the standing of each
//! credential they record at a chosen horizon.
//!
//! # Trust scope
//!
//! The ledger holds what was presented. [`TelLedger::heads`] names the last presented events
//! about a credential, so that a later one its issuer's log seals can be noticed. That the
//! issuer's log is itself current is for the caller to establish.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use cesr::core::version::{CesrVersion, Protocol, VersionField};
use keri::{
    BlindableRegistryRejection, BlindableRegistryState, CredentialState, RegistryHeadState,
    RegistryRejection, RegistryState, UtcTimestamp,
};
use keri_codec::{BlindableTelMessage, Message, TelMessage};
use keri_events::{
    BackedRevoke, BlidAttributeBlock, BlindableTelEvent, Identifier, KeriEvent, MessageType,
    Revoke, Said, Seal, TelEvent, TransactionDisclosure, TransactionState,
};

use crate::VerificationPolicy;
use crate::blindable_registry::sealing_event;
use crate::blinded_opening::attached_openings;
use crate::credential_registry::{extend_credential, incept_credential, incept_registry};
use crate::error::VerifyError;
use crate::event_coordinate::EventCoordinate;
use crate::kel::{VerifiedEvent, VerifiedKel};
use crate::kel_bundle::KelBundle;
use crate::signature_budget::SignatureBudget;
use crate::stream_bounds::{check_stream_size, increment_frame_count};

/// Wire text of the transaction state that withdraws a credential.
pub const REVOKED_STATE: &str = "revoked";

/// Whether `frame` opens with a blindable registry event (`rip`, `bup` or `upd`), whose
/// attachments are counted under genus 2.00 whatever stream carries it.
#[must_use]
pub fn opens_blindable_tel_frame(frame: &[u8]) -> bool {
    MessageHead::of(frame) == MessageHead::BlindableRegistryEvent
}

/// What the head of a serialized message says it is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MessageHead {
    /// A KERI event, receipt or V1 registry event.
    Keri,
    /// An ACDC credential body.
    Credential,
    /// An ACDC 2.00 blindable registry event, whose attachments use genus 2.00 counters
    /// whatever genus the surrounding stream uses.
    BlindableRegistryEvent,
}

impl MessageHead {
    /// Read the version string `message` opens with. A message without one is left for the
    /// KERI parser to refuse.
    pub(crate) fn of(message: &[u8]) -> Self {
        let version = message
            .strip_prefix(b"{\"v\":\"")
            .and_then(|tail| VersionField::parse(tail).ok())
            .map(|(field, _tail)| field);
        match version {
            Some(field) if field.proto() == Protocol::Acdc => match field.cesr_version() {
                CesrVersion::V1 => Self::Credential,
                CesrVersion::V2 => Self::BlindableRegistryEvent,
            },
            Some(_) | None => Self::Keri,
        }
    }

    /// Genus whose code table counts the message's attachments.
    pub(crate) const fn attachment_genus(self, policy: VerificationPolicy) -> CesrVersion {
        match self {
            Self::BlindableRegistryEvent => CesrVersion::V2,
            Self::Keri | Self::Credential => policy.genus(),
        }
    }
}

/// Instant at which credential standing is judged.
#[derive(Clone, Copy, Debug)]
pub(crate) enum StandingHorizon {
    /// The latest presented state, whatever datetimes it carries.
    Head,
    /// The state as of this instant, by the datetimes the issuer declared.
    At(UtcTimestamp),
}

impl StandingHorizon {
    /// Whether an update declared at `datetime` lies beyond the horizon. An update whose
    /// datetime does not parse never does, so it cannot hide a revocation.
    fn place(self, datetime: &str) -> Placement {
        match (self, UtcTimestamp::parse(datetime)) {
            (Self::At(horizon), Ok(declared)) if declared > horizon => Placement::Beyond,
            _ => Placement::Within,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Placement {
    Within,
    Beyond,
}

/// Registry evidence for one credential at one horizon.
#[derive(Clone, Copy)]
pub(crate) enum CredentialStanding<'l> {
    /// No presented registry has the identifier the credential names.
    Unrecorded,
    /// A V1 registry and, if one was issued, the credential's state in it.
    Transaction {
        registry: &'l RegistryState,
        credential: Option<&'l CredentialState>,
        issued_at: Option<&'l str>,
    },
    /// A blindable registry at the update that decides the credential's standing.
    Blindable {
        registry: &'l BlindableRegistryState,
        opening: Option<&'l BlidAttributeBlock<'l>>,
        issued_at: Option<&'l str>,
    },
}

impl<'l> CredentialStanding<'l> {
    /// Datetime the issuer declared for the issuance.
    pub(crate) const fn issued_at(&self) -> Option<&'l str> {
        match self {
            Self::Unrecorded => None,
            Self::Transaction { issued_at, .. } | Self::Blindable { issued_at, .. } => *issued_at,
        }
    }
}

struct DatedCredentialState {
    state: CredentialState,
    datetime: String,
}

/// What a revocation says, whether or not its registry has backers.
#[derive(Clone, Copy)]
struct DeclaredRevocation<'e> {
    credential: &'e Said<'e>,
    datetime: &'e str,
}

impl<'e> From<&'e Revoke<'e>> for DeclaredRevocation<'e> {
    fn from(event: &'e Revoke<'e>) -> Self {
        Self {
            credential: event.credential_said(),
            datetime: event.datetime(),
        }
    }
}

impl<'e> From<&'e BackedRevoke<'e>> for DeclaredRevocation<'e> {
    fn from(event: &'e BackedRevoke<'e>) -> Self {
        Self {
            credential: event.credential_said(),
            datetime: event.datetime(),
        }
    }
}

struct CredentialLog {
    issuance: DatedCredentialState,
    revocation: Option<DatedCredentialState>,
}

impl CredentialLog {
    /// Coordinate of the last presented event, at whatever datetime it was declared.
    fn head(&self) -> EventCoordinate {
        let latest = self.revocation.as_ref().unwrap_or(&self.issuance);
        let credential = Identifier::SelfAddressing(latest.state.credential().clone());
        EventCoordinate::from_seal(&credential, latest.state.sn(), latest.state.head())
    }
}

struct RegistryLog {
    state: RegistryState,
    credentials: Vec<CredentialLog>,
}

impl RegistryLog {
    fn head(&self) -> EventCoordinate {
        let registry = Identifier::SelfAddressing(self.state.id().clone());
        EventCoordinate::from_seal(&registry, self.state.sn(), self.state.latest())
    }

    fn credential(&self, credential: &Said<'_>) -> Option<&CredentialLog> {
        self.credentials
            .iter()
            .find(|log| log.issuance.state.credential() == credential)
    }

    fn standing(&self, credential: &Said<'_>, horizon: StandingHorizon) -> CredentialStanding<'_> {
        let log = self.credential(credential);
        let deciding = log.map(|log| {
            log.revocation
                .as_ref()
                .filter(|revocation| horizon.place(&revocation.datetime) == Placement::Within)
                .unwrap_or(&log.issuance)
        });
        CredentialStanding::Transaction {
            registry: &self.state,
            credential: deciding.map(|dated| &dated.state),
            issued_at: log.map(|log| log.issuance.datetime.as_str()),
        }
    }
}

struct BlindableUpdate {
    /// State of the registry right after this update.
    state: BlindableRegistryState,
    datetime: String,
    /// An opening the issuer attached to the update. It fits the update's BLID.
    attached: Option<BlidAttributeBlock<'static>>,
}

struct BlindableRegistryLog {
    inception: BlindableRegistryState,
    updates: Vec<BlindableUpdate>,
}

/// What one update says, given the openings presented.
#[derive(Clone, Copy)]
enum UpdateReading<'l> {
    /// The update names this disclosure, through `opening` if it is blinded.
    Disclosed {
        disclosure: &'l TransactionDisclosure<'l>,
        opening: Option<&'l BlidAttributeBlock<'l>>,
    },
    /// The update is blinded and no presented opening fits it.
    Opaque,
}

impl BlindableUpdate {
    /// Read the update with the opening attached to it, or else with one of `openings`.
    fn read<'l>(&'l self, openings: &'l [BlidAttributeBlock<'l>]) -> UpdateReading<'l> {
        match self.state.head() {
            RegistryHeadState::Disclosed(disclosure) => UpdateReading::Disclosed {
                disclosure,
                opening: None,
            },
            RegistryHeadState::Incepted | RegistryHeadState::Blinded { .. } => self
                .attached
                .as_ref()
                .or_else(|| {
                    openings
                        .iter()
                        .find(|opening| self.state.reveal(opening).is_ok())
                })
                .map_or(UpdateReading::Opaque, |opening| UpdateReading::Disclosed {
                    disclosure: &opening.disclosure,
                    opening: Some(opening),
                }),
        }
    }
}

/// The update that decides a credential's standing so far.
struct DecidingUpdate<'l> {
    update: &'l BlindableUpdate,
    opening: Option<&'l BlidAttributeBlock<'l>>,
    finality: Finality,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Finality {
    /// A later update may still change the standing.
    Open,
    /// The credential was revoked, which nothing undoes.
    Revoked,
}

impl BlindableRegistryLog {
    /// State of the registry after the last presented update.
    fn latest(&self) -> &BlindableRegistryState {
        self.updates
            .last()
            .map_or(&self.inception, |update| &update.state)
    }

    fn head(&self) -> EventCoordinate {
        let latest = self.latest();
        let registry = Identifier::SelfAddressing(latest.id().clone());
        EventCoordinate::from_seal(&registry, latest.sn(), latest.latest())
    }

    /// Walk the updates in order and keep the one that decides `credential`'s standing.
    ///
    /// An update that names another credential says nothing here. One that stays blinded may
    /// be this credential's revocation, so it leaves the standing without evidence.
    fn standing<'l>(
        &'l self,
        credential: &Said<'_>,
        openings: &'l [BlidAttributeBlock<'l>],
        horizon: StandingHorizon,
    ) -> CredentialStanding<'l> {
        let mut issued_at: Option<&'l str> = None;
        let mut deciding: Option<DecidingUpdate<'l>> = None;
        for update in &self.updates {
            let within = horizon.place(&update.datetime) == Placement::Within;
            let reading = update.read(openings);
            if let UpdateReading::Disclosed { disclosure, .. } = reading
                && disclosure.acdc.as_ref() == Some(credential)
            {
                issued_at = issued_at.or(Some(&update.datetime));
            }
            let settled = deciding
                .as_ref()
                .is_some_and(|earlier| earlier.finality == Finality::Revoked);
            // With nothing earlier to fall back on, an update beyond the horizon still
            // decides: its issuance datetime is what the caller then refuses.
            if settled || (!within && deciding.is_some()) {
                continue;
            }
            deciding = decide(update, reading, credential).or(deciding);
        }
        deciding.map_or(
            CredentialStanding::Blindable {
                registry: &self.inception,
                opening: None,
                issued_at: None,
            },
            |decided| CredentialStanding::Blindable {
                registry: &decided.update.state,
                opening: decided.opening,
                issued_at,
            },
        )
    }
}

/// `update` as the deciding one, unless it is about another credential.
fn decide<'l>(
    update: &'l BlindableUpdate,
    reading: UpdateReading<'l>,
    credential: &Said<'_>,
) -> Option<DecidingUpdate<'l>> {
    match reading {
        UpdateReading::Opaque => Some(DecidingUpdate {
            update,
            opening: None,
            finality: Finality::Open,
        }),
        UpdateReading::Disclosed {
            disclosure,
            opening,
        } => (disclosure.acdc.as_ref() == Some(credential)).then(|| {
            let state = disclosure.state.as_ref().map(TransactionState::as_str);
            DecidingUpdate {
                update,
                opening,
                finality: if state == Some(REVOKED_STATE) {
                    Finality::Revoked
                } else {
                    Finality::Open
                },
            }
        }),
    }
}

/// Registry messages parsed but not yet judged.
#[derive(Default)]
pub(crate) struct PendingTelMessages<'a> {
    transactions: Vec<TelMessage<'a>>,
    blindable: Vec<BlindableTelMessage<'a>>,
}

impl<'a> PendingTelMessages<'a> {
    /// Parse every message in `frames`.
    pub(crate) fn parse(
        policy: VerificationPolicy,
        frames: &[&'a [u8]],
        budget: &mut SignatureBudget,
    ) -> Result<Self, VerifyError> {
        let mut pending = Self::default();
        let mut count = 0_usize;
        for frame in frames {
            check_stream_size(policy, frame)?;
            let mut remaining = *frame;
            while !remaining.is_empty() {
                count = increment_frame_count(count, policy.max_stream_frame_count())?;
                let genus = MessageHead::of(remaining).attachment_genus(policy);
                let (message, rest) =
                    Message::parse_with_genus(remaining, policy.frame_limits(), genus)
                        .map_err(VerifyError::Message)?;
                pending.push(policy, message, budget)?;
                remaining = rest;
            }
        }
        Ok(pending)
    }

    /// Take one registry message, charging its attached signatures to `budget`.
    pub(crate) fn push(
        &mut self,
        policy: VerificationPolicy,
        message: Message<'a>,
        budget: &mut SignatureBudget,
    ) -> Result<(), VerifyError> {
        let kind = match message {
            Message::Tel(tel) => {
                let limit = policy.max_signature_verification_count();
                let attached = tel
                    .sigs()
                    .len()
                    .checked_add(tel.backer_sigs().len())
                    .ok_or(VerifyError::SignatureVerificationLimitExceeded { limit })?;
                budget.consume(attached)?;
                self.transactions.push(*tel);
                return Ok(());
            }
            Message::BlindableTel(blindable) => {
                budget.consume(blindable.sigs().len())?;
                self.blindable.push(*blindable);
                return Ok(());
            }
            Message::Event(event) => event.event().message_type(),
            Message::Receipt(_) => MessageType::Rct,
            Message::Exn(_) => MessageType::Exn,
            Message::Routed(routed) => routed.routed().kind(),
        };
        Err(VerifyError::UnexpectedMessageKind { kind })
    }
}

/// Every presented registry, judged against its issuer's verified key event log.
pub(crate) struct TelLedger {
    registries: Vec<RegistryLog>,
    blindable: Vec<BlindableRegistryLog>,
}

impl TelLedger {
    /// Judge `pending` against the logs in `kels`.
    ///
    /// A message that belongs to a registry whose inception or issuer log was not presented
    /// is left out: its credentials then have no standing. A message that contradicts an
    /// accepted one is refused.
    pub(crate) fn verify(
        policy: VerificationPolicy,
        pending: &PendingTelMessages<'_>,
        kels: &KelBundle,
    ) -> Result<Self, VerifyError> {
        let mut ledger = Self {
            registries: Vec::new(),
            blindable: Vec::new(),
        };
        ledger.accept_transactions(policy, &pending.transactions, kels)?;
        ledger.accept_blindable(policy, &pending.blindable, kels)?;
        Ok(ledger)
    }

    /// Accept inceptions, then issuances, then revocations, so presentation order is
    /// irrelevant.
    fn accept_transactions(
        &mut self,
        policy: VerificationPolicy,
        messages: &[TelMessage<'_>],
        kels: &KelBundle,
    ) -> Result<(), VerifyError> {
        for message in messages {
            match message.event() {
                TelEvent::RegistryInception(inception) => {
                    self.accept_registry(policy, message, inception.issuer(), kels)?;
                }
                TelEvent::RegistryRotation(_) => {
                    return Err(VerifyError::UnexpectedMessageKind {
                        kind: MessageType::Vrt,
                    });
                }
                TelEvent::Issue(_)
                | TelEvent::BackedIssue(_)
                | TelEvent::Revoke(_)
                | TelEvent::BackedRevoke(_) => {}
            }
        }
        for message in messages {
            match message.event() {
                TelEvent::Issue(iss) => {
                    self.accept_issuance(message, iss.registry_said(), iss.datetime(), kels)?;
                }
                TelEvent::BackedIssue(bis) => {
                    self.accept_issuance(message, bis.registry_said(), bis.datetime(), kels)?;
                }
                _ => {}
            }
        }
        for message in messages {
            match message.event() {
                TelEvent::Revoke(rev) => {
                    self.accept_revocation(message, rev.registry_said(), rev.into(), kels)?;
                }
                TelEvent::BackedRevoke(brv) => {
                    let Seal::Event {
                        i: Identifier::SelfAddressing(registry),
                        ..
                    } = brv.anchor()
                    else {
                        continue;
                    };
                    self.accept_revocation(message, registry, brv.into(), kels)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn accept_registry(
        &mut self,
        policy: VerificationPolicy,
        message: &TelMessage<'_>,
        issuer: &Identifier<'_>,
        kels: &KelBundle,
    ) -> Result<(), VerifyError> {
        let Some(kel) = kels.kel(issuer) else {
            return Ok(());
        };
        if self
            .registries
            .iter()
            .any(|log| log.state.id() == message.event().said())
        {
            return Ok(());
        }
        kel.require_witness_floor(policy)?;
        self.registries.push(RegistryLog {
            state: incept_registry(message, kel)?,
            credentials: Vec::new(),
        });
        Ok(())
    }

    fn accept_issuance(
        &mut self,
        message: &TelMessage<'_>,
        registry: &Said<'_>,
        datetime: &str,
        kels: &KelBundle,
    ) -> Result<(), VerifyError> {
        let Some(log) = self
            .registries
            .iter_mut()
            .find(|log| log.state.id() == registry)
        else {
            return Ok(());
        };
        let kel = issuer_of(&log.state, kels)?;
        let state = incept_credential(&log.state, message, kel)?;
        let earlier = log
            .credentials
            .iter()
            .find(|entry| entry.issuance.state.credential() == state.credential());
        match earlier {
            Some(entry) if entry.issuance.state.head() == state.head() => Ok(()),
            Some(entry) => {
                extend_credential(&log.state, &entry.issuance.state, message, kel).map(|_state| ())
            }
            None => {
                log.credentials.push(CredentialLog {
                    issuance: DatedCredentialState {
                        state,
                        datetime: String::from(datetime),
                    },
                    revocation: None,
                });
                Ok(())
            }
        }
    }

    fn accept_revocation(
        &mut self,
        message: &TelMessage<'_>,
        registry: &Said<'_>,
        revocation: DeclaredRevocation<'_>,
        kels: &KelBundle,
    ) -> Result<(), VerifyError> {
        let Some(log) = self
            .registries
            .iter_mut()
            .find(|log| log.state.id() == registry)
        else {
            return Ok(());
        };
        let Some(entry) = log
            .credentials
            .iter_mut()
            .find(|entry| entry.issuance.state.credential() == revocation.credential)
        else {
            return Ok(());
        };
        let latest = entry
            .revocation
            .as_ref()
            .map_or(&entry.issuance.state, |accepted| &accepted.state);
        if latest.head() == message.event().said() {
            return Ok(());
        }
        let kel = issuer_of(&log.state, kels)?;
        let state = extend_credential(&log.state, latest, message, kel)?;
        entry.revocation = Some(DatedCredentialState {
            state,
            datetime: String::from(revocation.datetime),
        });
        Ok(())
    }

    fn accept_blindable(
        &mut self,
        policy: VerificationPolicy,
        messages: &[BlindableTelMessage<'_>],
        kels: &KelBundle,
    ) -> Result<(), VerifyError> {
        let mut ordered: Vec<&BlindableTelMessage<'_>> = messages.iter().collect();
        ordered.sort_by_key(|message| message.event().sn().value());
        for message in ordered {
            match message.event() {
                BlindableTelEvent::Inception(inception) => {
                    self.accept_blindable_registry(policy, message, inception.issuer(), kels)?;
                }
                BlindableTelEvent::BlindedUpdate(update) => {
                    self.accept_update(message, &update.header().datetime, kels)?;
                }
                BlindableTelEvent::Update(update) => {
                    self.accept_update(message, &update.header().datetime, kels)?;
                }
            }
        }
        Ok(())
    }

    fn accept_blindable_registry(
        &mut self,
        policy: VerificationPolicy,
        message: &BlindableTelMessage<'_>,
        issuer: &Identifier<'_>,
        kels: &KelBundle,
    ) -> Result<(), VerifyError> {
        let Some(kel) = kels.kel(issuer) else {
            return Ok(());
        };
        kel.require_witness_floor(policy)?;
        // A repeated inception is judged too: its copy may name another source.
        let inception =
            BlindableRegistryState::incept(message.event(), anchoring_event(kel, message))
                .map_err(blindable_rejected)?;
        if self
            .blindable
            .iter()
            .any(|log| log.inception.id() == inception.id())
        {
            return Ok(());
        }
        self.blindable.push(BlindableRegistryLog {
            inception,
            updates: Vec::new(),
        });
        Ok(())
    }

    /// Append the update in `message` to its registry's log.
    ///
    /// A repeated update replaces the accepted copy once it has passed the same judgment, so a
    /// copy that carries an opening the first one lacked still contributes it.
    fn accept_update(
        &mut self,
        message: &BlindableTelMessage<'_>,
        datetime: &str,
        kels: &KelBundle,
    ) -> Result<(), VerifyError> {
        let event = message.event();
        let Some(log) = self
            .blindable
            .iter_mut()
            .find(|log| log.inception.id() == event.registry())
        else {
            return Ok(());
        };
        let repeated = log
            .updates
            .pop_if(|accepted| accepted.state.latest() == event.said());
        let anchor = kels
            .kel(log.inception.issuer())
            .and_then(|kel| anchoring_event(kel, message));
        let state = log
            .latest()
            .ingest(event, anchor)
            .map_err(blindable_rejected)?;
        let attached = fitting_opening(&state, message)?
            .or_else(|| repeated.and_then(|accepted| accepted.attached));
        log.updates.push(BlindableUpdate {
            state,
            datetime: String::from(datetime),
            attached,
        });
        Ok(())
    }

    /// The evidence `registry` holds about `credential` at `horizon`.
    pub(crate) fn standing<'l>(
        &'l self,
        registry: &Said<'_>,
        credential: &Said<'_>,
        openings: &'l [BlidAttributeBlock<'l>],
        horizon: StandingHorizon,
    ) -> CredentialStanding<'l> {
        let transaction = self
            .registries
            .iter()
            .find(|log| log.state.id() == registry)
            .map(|log| log.standing(credential, horizon));
        transaction
            .or_else(|| {
                self.blindable
                    .iter()
                    .find(|log| log.inception.id() == registry)
                    .map(|log| log.standing(credential, openings, horizon))
            })
            .unwrap_or(CredentialStanding::Unrecorded)
    }

    /// Coordinates of the last presented events that bear on `credential`: the head of
    /// `registry` and, if that is a V1 registry, the head of the credential's own log.
    ///
    /// They do not depend on a horizon: whether an absent event lies beyond one is unknown.
    pub(crate) fn heads(
        &self,
        registry: &Said<'_>,
        credential: &Said<'_>,
    ) -> impl Iterator<Item = EventCoordinate> {
        let transaction = self
            .registries
            .iter()
            .find(|log| log.state.id() == registry);
        let issued = transaction.and_then(|log| log.credential(credential));
        let blindable = self
            .blindable
            .iter()
            .find(|log| log.inception.id() == registry);
        transaction
            .map(RegistryLog::head)
            .into_iter()
            .chain(issued.map(CredentialLog::head))
            .chain(blindable.map(BlindableRegistryLog::head))
    }
}

/// The event of `issuer` that authorizes `message`: the one its source couple (`-G`) names, or
/// the first that seals it if it names none. The registry fold checks that it holds the seal.
fn anchoring_event<'k>(
    issuer: &'k VerifiedKel,
    message: &BlindableTelMessage<'_>,
) -> Option<&'k KeriEvent<'static>> {
    let Some(source) = message.source() else {
        return sealing_event(issuer, message.event());
    };
    issuer
        .event_at(source.sn().value())
        .map(VerifiedEvent::event)
        .filter(|event| event.said() == source.said())
}

/// An opening attached to the blinded update `message` that led to `state`. Every attached
/// opening must fit the update's BLID; those that do all say the same.
fn fitting_opening(
    state: &BlindableRegistryState,
    message: &BlindableTelMessage<'_>,
) -> Result<Option<BlidAttributeBlock<'static>>, VerifyError> {
    let BlindableTelEvent::BlindedUpdate(_) = message.event() else {
        return Ok(None);
    };
    attached_openings(message).try_fold(None, |fitting, opening| {
        let opening = opening.map_err(|source| VerifyError::BlindedOpening(Box::new(source)))?;
        state.reveal(&opening).map_err(blindable_rejected)?;
        Ok(fitting.or(Some(opening)))
    })
}

fn issuer_of<'k>(
    registry: &RegistryState,
    kels: &'k KelBundle,
) -> Result<&'k VerifiedKel, VerifyError> {
    kels.kel(registry.issuer())
        .ok_or_else(|| VerifyError::CredentialRegistry(Box::new(RegistryRejection::MissingIssuer)))
}

fn blindable_rejected(source: BlindableRegistryRejection) -> VerifyError {
    VerifyError::BlindableRegistry(Box::new(source))
}
