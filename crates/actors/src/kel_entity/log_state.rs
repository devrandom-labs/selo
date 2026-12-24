//! The committed log of one identifier, folded from its durable events.

use std::sync::Arc;

use keri::KeyStateSnapshot;
use keri_codec::ParsedCesrFrame;
use keri_events::{BasicPrefix, KeriEvent};
use mnesis::AggregateState;
use selo_core::{
    CesrFrame, ControllerAid, EventSaid, InfraNodeAid, PreVerifiedEvent, PreVerifiedEventError,
    RoleIdentifierError, SequenceNo,
};

use super::delegation::DelegationAnchor;
use super::event_frame::parse_key_event;
use super::ledger::{CommittedKelRecord, KelLedgerEvent, SupersededKelTransition};
use super::rejection::KelRejection;

/// Whether a log's durable events replayed into a consistent key event log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KelLogHealth {
    /// Every replayed event extended the log.
    Sound,
    /// A replayed event did not extend the log; the log decides nothing further.
    Corrupted,
}

/// The witness set an establishment event resolved, governing events from `since` on.
#[derive(Clone, Debug)]
struct GoverningWitnesses {
    since: SequenceNo,
    witnesses: Vec<BasicPrefix<'static>>,
}

#[derive(Clone, Debug)]
struct KelLog {
    key_state: Option<KeyStateSnapshot>,
    records: Vec<CommittedKelRecord>,
    record_generations: Vec<u64>,
    governing: Vec<GoverningWitnesses>,
    branch_generation: u64,
    health: KelLogHealth,
}

impl KelLog {
    /// Extend the log with `record`, or mark it corrupted when `record` does not extend it.
    ///
    /// The fold cannot fail, and a record that does not chain was never decided by this
    /// aggregate: the log stops at its last consistent event and refuses further decisions.
    fn commit(&mut self, record: &CommittedKelRecord) {
        if self.health == KelLogHealth::Corrupted {
            return;
        }
        match extending_event(self.key_state.as_ref(), self.records.len(), record) {
            Some(event) => self.push(record, event.event()),
            None => self.health = KelLogHealth::Corrupted,
        }
    }

    /// Replace the committed events from `transition.from_sn` on with its rotation, or mark
    /// the log corrupted and leave its events untouched when the transition does not apply.
    fn supersede(&mut self, transition: &SupersededKelTransition) {
        if self.health == KelLogHealth::Corrupted {
            return;
        }
        let Some(kept) = self.kept_before(transition) else {
            self.health = KelLogHealth::Corrupted;
            return;
        };
        let rewound = self.records.get(..kept).and_then(key_state_of);
        let replacement = rewound
            .as_ref()
            .and_then(|state| extending_event(Some(state), kept, &transition.replacement));
        let Some(replacement) = replacement else {
            self.health = KelLogHealth::Corrupted;
            return;
        };
        let Some(next_generation) = self.branch_generation.checked_add(1) else {
            self.health = KelLogHealth::Corrupted;
            return;
        };
        self.records.truncate(kept);
        self.record_generations.truncate(kept);
        self.governing.retain(|set| set.since < transition.from_sn);
        self.key_state = rewound;
        self.branch_generation = next_generation;
        self.push(&transition.replacement, replacement.event());
    }

    /// How many leading events `transition` keeps, when it supersedes a committed event.
    fn kept_before(&self, transition: &SupersededKelTransition) -> Option<usize> {
        usize::try_from(transition.from_sn.value())
            .ok()
            .filter(|kept| *kept < self.records.len())
    }

    /// Record `record`, whose `event` was checked to extend the log.
    fn push(&mut self, record: &CommittedKelRecord, event: &KeriEvent<'_>) {
        let Some(next) = folded(self.key_state.take(), event) else {
            self.health = KelLogHealth::Corrupted;
            return;
        };
        if is_establishment(event) {
            self.governing.push(GoverningWitnesses {
                since: record.sn,
                witnesses: next
                    .view()
                    .witnesses()
                    .iter()
                    .map(|member| member.clone().into_static())
                    .collect(),
            });
        }
        self.records.push(record.clone());
        self.record_generations.push(self.branch_generation);
        self.key_state = Some(next);
    }
}

/// The parsed event of `record`, when `record` is the next event after `held` events that
/// established `key_state`.
fn extending_event(
    key_state: Option<&KeyStateSnapshot>,
    held: usize,
    record: &CommittedKelRecord,
) -> Option<ParsedCesrFrame> {
    let next_sn = u128::try_from(held).ok()?;
    let event = parse_key_event(&record.frame).ok()?;
    let extends = record.sn.value() == next_sn
        && SequenceNo::from(event.sequence_no()) == record.sn
        && EventSaid::new(event.event_said().clone()) == record.event_said
        && continues(key_state, event.event());
    extends.then_some(event)
}

/// Whether `event` is of a kind and identifier that can follow the log behind `key_state`.
fn continues(key_state: Option<&KeyStateSnapshot>, event: &KeriEvent<'_>) -> bool {
    let incepts = matches!(
        event,
        KeriEvent::Inception(_) | KeriEvent::DelegatedInception(_)
    );
    key_state.map_or(incepts, |state| {
        !incepts && state.view().prefix() == event.prefix()
    })
}

/// The key state after `event`, folded without verifying it: the decision that committed
/// the event verified its signatures.
pub(super) fn folded(
    prior: Option<KeyStateSnapshot>,
    event: &KeriEvent<'_>,
) -> Option<KeyStateSnapshot> {
    match (prior, event) {
        (None, KeriEvent::Inception(icp)) => Some(KeyStateSnapshot::genesis(icp)),
        (None, KeriEvent::DelegatedInception(dip)) => {
            Some(KeyStateSnapshot::genesis(dip.inception()).advance(event))
        }
        (
            None,
            KeriEvent::Rotation(_) | KeriEvent::DelegatedRotation(_) | KeriEvent::Interaction(_),
        ) => None,
        (Some(prior), successor) => Some(prior.advance(successor)),
    }
}

/// The key state `records` establish, when they are committed records in sequence.
fn key_state_of(records: &[CommittedKelRecord]) -> Option<KeyStateSnapshot> {
    records.iter().try_fold(None, |prior, record| {
        let event = parse_key_event(&record.frame).ok()?;
        folded(prior, event.event()).map(Some)
    })?
}

/// The parsed event of the committed `record`.
pub(super) fn recorded_event(record: &CommittedKelRecord) -> Result<ParsedCesrFrame, KelRejection> {
    parse_key_event(&record.frame).map_err(|fault| KelRejection::RecordedFrame {
        sn: record.sn,
        fault,
    })
}

/// A committed event among `records` that seals `delegated`, searched from the head back: a
/// delegator seals an event shortly before that event is submitted.
fn sealing_event(
    records: &[CommittedKelRecord],
    delegated: &KeriEvent<'_>,
) -> Result<Option<ParsedCesrFrame>, KelRejection> {
    records
        .iter()
        .rev()
        .map(recorded_event)
        .find(|parsed| match parsed {
            Ok(event) => event.event().anchor_position(delegated).is_some(),
            Err(_unreadable) => true,
        })
        .transpose()
}

const fn is_establishment(event: &KeriEvent<'_>) -> bool {
    matches!(
        event,
        KeriEvent::Inception(_)
            | KeriEvent::DelegatedInception(_)
            | KeriEvent::Rotation(_)
            | KeriEvent::DelegatedRotation(_)
    )
}

/// The committed key event log of one identifier and the key state it establishes.
#[derive(Clone, Debug)]
pub struct KelAggregateState {
    log: Arc<KelLog>,
}

impl AggregateState for KelAggregateState {
    type Event = KelLedgerEvent;

    fn initial() -> Self {
        Self {
            log: Arc::new(KelLog {
                key_state: None,
                records: Vec::new(),
                record_generations: Vec::new(),
                governing: Vec::new(),
                branch_generation: 0,
                health: KelLogHealth::Sound,
            }),
        }
    }

    fn apply(mut self, event: &Self::Event) -> Self {
        let log = Arc::make_mut(&mut self.log);
        match event {
            KelLedgerEvent::EventCommitted(record) => log.commit(record),
            KelLedgerEvent::EventSuperseded(transition) => log.supersede(transition),
        }
        self
    }
}

impl KelAggregateState {
    /// The key state the committed log establishes, once an inception is committed.
    #[must_use]
    pub fn key_state(&self) -> Option<&KeyStateSnapshot> {
        self.log.key_state.as_ref()
    }

    /// Key state snapshot at the latest committed establishment event (`icp`/`dip`/`rot`/`drt`),
    /// for BADA reply authentication when trailing `ixn` events advance `sn` past `last_establishment`.
    #[must_use]
    pub fn last_establishment_key_state(&self) -> Option<KeyStateSnapshot> {
        let current = self.log.key_state.as_ref()?;
        let view = current.view();
        let est_sn = view.last_establishment().sn.value();
        if view.sn().value() == est_sn {
            return Some(current.clone());
        }
        let est_idx = usize::try_from(est_sn).ok()?;
        let prefix = self.log.records.get(..=est_idx)?;
        key_state_of(prefix)
    }

    /// Whether the durable events replayed into a consistent log.
    #[must_use]
    pub fn health(&self) -> KelLogHealth {
        self.log.health
    }

    /// Monotonic supersession branch generation (`0` before any Rule A superseding recovery,
    /// incremented by `1` on each superseding transition).
    #[must_use]
    pub fn branch_generation(&self) -> u64 {
        self.log.branch_generation
    }

    /// The branch generation at which the record at `sn` was committed.
    #[must_use]
    pub fn record_branch_generation_at(&self, sn: SequenceNo) -> Option<u64> {
        usize::try_from(sn.value())
            .ok()
            .and_then(|index| self.log.record_generations.get(index).copied())
    }

    pub(super) fn record_generations(&self) -> &[u64] {
        &self.log.record_generations
    }

    pub(super) fn restore_generations(
        mut self,
        branch_generation: u64,
        record_generations: Vec<u64>,
    ) -> Self {
        let log = Arc::make_mut(&mut self.log);
        if log.health == KelLogHealth::Corrupted {
            return self;
        }
        log.branch_generation = branch_generation;
        if record_generations.len() == log.records.len() {
            let valid_order = record_generations.windows(2).all(|pair| pair[0] <= pair[1])
                && record_generations
                    .last()
                    .is_none_or(|&last| last <= branch_generation);
            if valid_order {
                log.record_generations = record_generations;
            } else {
                log.health = KelLogHealth::Corrupted;
            }
        } else if record_generations.is_empty() && branch_generation == 0 {
            log.record_generations = vec![0; log.records.len()];
        } else {
            log.health = KelLogHealth::Corrupted;
        }
        self
    }

    /// Number of committed events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.log.records.len()
    }

    /// Whether no event is committed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.log.records.is_empty()
    }

    /// The committed events in sequence order.
    #[must_use]
    pub fn records(&self) -> &[CommittedKelRecord] {
        &self.log.records
    }

    /// The event committed at `sn`.
    #[must_use]
    pub fn record_at(&self, sn: SequenceNo) -> Option<&CommittedKelRecord> {
        usize::try_from(sn.value())
            .ok()
            .and_then(|index| self.log.records.get(index))
    }

    /// Governing witness set at `sn`, resolved from the latest establishment event at or
    /// before `sn`.
    #[must_use]
    pub(crate) fn governing_witnesses_at(&self, sn: SequenceNo) -> Option<&[BasicPrefix<'static>]> {
        self.record_at(sn)?;
        self.log
            .governing
            .iter()
            .rfind(|set| set.since <= sn)
            .map(|set| set.witnesses.as_slice())
    }

    /// Place of `witness` in the witness set governing the event committed at `sn`.
    ///
    /// The set is the one the latest establishment event at or before `sn` resolved, so a
    /// witness cut by a later rotation keeps its place for the events it governed.
    #[must_use]
    pub fn witness_index_at(&self, sn: SequenceNo, witness: &InfraNodeAid) -> Option<u32> {
        self.governing_witnesses_at(sn)?
            .iter()
            .position(|member| member == witness.as_basic_prefix())
            .and_then(|place| u32::try_from(place).ok())
    }

    /// The event `frame` carries, as this log decides it for `subject`: parsed, bound to its
    /// coordinate, and bound to the delegator this log names.
    ///
    /// # Errors
    /// Returns [`KelRejection::LogCorrupted`] if the log failed to replay,
    /// [`KelRejection::Frame`] if `frame` is not one signed key event,
    /// [`KelRejection::Inadmissible`] if the event cannot belong to a key event log, and
    /// [`KelRejection::OtherSubject`] if it names another identifier.
    pub(crate) fn submitted_event(
        &self,
        subject: &ControllerAid,
        frame: &CesrFrame,
    ) -> Result<PreVerifiedEvent, KelRejection> {
        if self.log.health == KelLogHealth::Corrupted {
            return Err(KelRejection::LogCorrupted);
        }
        let delegator = self.delegator().map_err(|refusal| {
            KelRejection::Inadmissible(PreVerifiedEventError::NamedDelegator(refusal))
        })?;
        let parsed = parse_key_event(frame).map_err(KelRejection::Frame)?;
        let event =
            PreVerifiedEvent::admit(parsed, delegator).map_err(KelRejection::Inadmissible)?;
        if event.subject() != subject {
            return Err(KelRejection::OtherSubject {
                named: event.subject().clone(),
            });
        }
        Ok(event)
    }

    /// What this log, as a delegator's, holds for `delegated`: its key state with a committed
    /// event of its own that seals `delegated`, or with its latest committed event when none
    /// seals it. `None` while the log holds no inception.
    ///
    /// # Errors
    /// Returns [`KelRejection::LogCorrupted`] if the log failed to replay, and
    /// [`KelRejection::RecordedFrame`] if a committed record no longer parses.
    pub fn anchor_for(
        &self,
        delegated: &PreVerifiedEvent,
    ) -> Result<Option<DelegationAnchor>, KelRejection> {
        self.anchor_for_contest(delegated, None)
    }

    /// As [`Self::anchor_for`], additionally resolving the delegator's committed sealing event
    /// for `incumbent` when `delegated` contests an already-committed delegated event at the
    /// same sequence number (enabling KERI Rules B1–B3 `drt`-vs-`drt` adjudication).
    ///
    /// # Errors
    /// Returns [`KelRejection::LogCorrupted`] if the log failed to replay, and
    /// [`KelRejection::RecordedFrame`] if a committed record no longer parses.
    pub fn anchor_for_contest(
        &self,
        delegated: &PreVerifiedEvent,
        incumbent: Option<&KeriEvent<'_>>,
    ) -> Result<Option<DelegationAnchor>, KelRejection> {
        if self.log.health == KelLogHealth::Corrupted {
            return Err(KelRejection::LogCorrupted);
        }
        let Some(delegator) = self.key_state() else {
            return Ok(None);
        };
        let delegating_event = match sealing_event(&self.log.records, delegated.frame().event())? {
            Some(sealing) => Some(sealing),
            None => self.log.records.last().map(recorded_event).transpose()?,
        };
        let incumbent_delegating_event = match incumbent {
            Some(existing) => sealing_event(&self.log.records, existing)?.map(Box::new),
            None => None,
        };
        Ok(delegating_event.map(|delegating_event| DelegationAnchor {
            delegator: delegator.clone(),
            delegating_event,
            incumbent_delegating_event,
        }))
    }

    /// The key state the events committed before `sn` establish, when `sn` is a committed
    /// position past the inception.
    pub(super) fn key_state_before(&self, sn: SequenceNo) -> Option<KeyStateSnapshot> {
        let earlier = usize::try_from(sn.value()).ok()?;
        self.log.records.get(..earlier).and_then(key_state_of)
    }

    /// The delegator of this identifier, when its inception was delegated.
    ///
    /// # Errors
    /// Returns the role refusal if the committed delegator cannot hold a key event log.
    fn delegator(&self) -> Result<Option<ControllerAid>, RoleIdentifierError> {
        self.key_state()
            .and_then(|state| {
                state
                    .view()
                    .delegator()
                    .map(|named| named.clone().into_static())
            })
            .map(ControllerAid::new)
            .transpose()
    }
}
