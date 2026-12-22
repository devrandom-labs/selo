//! The committed log of one identifier, folded from its durable events.

use std::sync::Arc;

use keri::KeyStateSnapshot;
use keri_codec::ParsedCesrFrame;
use keri_events::{BasicPrefix, KeriEvent};
use mnesis::AggregateState;
use selo_core::{ControllerAid, EventSaid, InfraNodeAid, RoleIdentifierError, SequenceNo};

use super::event_frame::parse_key_event;
use super::ledger::{CommittedKelRecord, KelLedgerEvent};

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
    governing: Vec<GoverningWitnesses>,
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
        let Some(event) = self.extending_event(record) else {
            self.health = KelLogHealth::Corrupted;
            return;
        };
        // Replay trusts the decision that committed the event: signatures were verified then.
        let next = match (self.key_state.take(), event.event()) {
            (None, KeriEvent::Inception(icp)) => KeyStateSnapshot::genesis(icp),
            (None, KeriEvent::DelegatedInception(dip)) => {
                KeyStateSnapshot::genesis(dip.inception()).advance(event.event())
            }
            (Some(prior), successor) => prior.advance(successor),
            (None, _) => {
                self.health = KelLogHealth::Corrupted;
                return;
            }
        };
        if is_establishment(event.event()) {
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
        self.key_state = Some(next);
    }

    /// The parsed event of `record`, when `record` is the next event of this log.
    fn extending_event(&self, record: &CommittedKelRecord) -> Option<ParsedCesrFrame> {
        let next_sn = u128::try_from(self.records.len()).ok()?;
        let event = parse_key_event(&record.frame).ok()?;
        let extends = record.sn.value() == next_sn
            && SequenceNo::from(event.sequence_no()) == record.sn
            && EventSaid::new(event.event_said().clone()) == record.event_said
            && self.continues_with(event.event());
        extends.then_some(event)
    }

    /// Whether `event` is of a kind and identifier that can follow the committed log.
    fn continues_with(&self, event: &KeriEvent<'_>) -> bool {
        let incepts = matches!(
            event,
            KeriEvent::Inception(_) | KeriEvent::DelegatedInception(_)
        );
        self.key_state.as_ref().map_or(incepts, |state| {
            !incepts && state.view().prefix() == event.prefix()
        })
    }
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
                governing: Vec::new(),
                health: KelLogHealth::Sound,
            }),
        }
    }

    fn apply(mut self, event: &Self::Event) -> Self {
        let log = Arc::make_mut(&mut self.log);
        match event {
            KelLedgerEvent::EventCommitted(record) => log.commit(record),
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

    /// Whether the durable events replayed into a consistent log.
    #[must_use]
    pub fn health(&self) -> KelLogHealth {
        self.log.health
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

    /// Place of `witness` in the witness set governing the event committed at `sn`.
    ///
    /// The set is the one the latest establishment event at or before `sn` resolved, so a
    /// witness cut by a later rotation keeps its place for the events it governed.
    #[must_use]
    pub fn witness_index_at(&self, sn: SequenceNo, witness: &InfraNodeAid) -> Option<u32> {
        self.record_at(sn)?;
        self.log
            .governing
            .iter()
            .rfind(|set| set.since <= sn)?
            .witnesses
            .iter()
            .position(|member| member == witness.as_basic_prefix())
            .and_then(|place| u32::try_from(place).ok())
    }

    /// The delegator of this identifier, when its inception was delegated.
    ///
    /// # Errors
    /// Returns the role refusal if the committed delegator cannot hold a key event log.
    pub(super) fn delegator(&self) -> Result<Option<ControllerAid>, RoleIdentifierError> {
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
