//! How many registries each issuer has created on this hub.

use std::collections::BTreeSet;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::num::NonZeroU32;

use mnesis::{AggregateState, DomainEvent, Events, Handle, aggregate, events};
use selo_bombay::TelRegistryRefusal;
use selo_core::{ControllerAid, EventSaid};
use serde::{Deserialize, Serialize};

use super::stream_key::keyed_by_text;

/// Stream key of one issuer's registry quota.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssuerTelQuotaId {
    issuer: ControllerAid,
    qb64: String,
}

impl IssuerTelQuotaId {
    /// The issuer whose quota this key names.
    #[must_use]
    pub const fn issuer(&self) -> &ControllerAid {
        &self.issuer
    }
}

impl From<ControllerAid> for IssuerTelQuotaId {
    fn from(issuer: ControllerAid) -> Self {
        let qb64 = issuer.to_qb64();
        Self { issuer, qb64 }
    }
}

keyed_by_text!(IssuerTelQuotaId, qb64);

/// Durable event emitted by [`IssuerTelQuotaEntity`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, DomainEvent)]
pub enum IssuerTelQuotaEvent {
    /// The issuer created a registry.
    RegistryCharged {
        /// The registry created.
        registry_said: EventSaid,
    },
}

/// The registries one issuer has created on this hub.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IssuerTelQuotaState {
    registries: BTreeSet<EventSaid>,
}

impl IssuerTelQuotaState {
    /// The registries charged to the issuer.
    #[must_use]
    pub const fn registries(&self) -> &BTreeSet<EventSaid> {
        &self.registries
    }
}

impl AggregateState for IssuerTelQuotaState {
    type Event = IssuerTelQuotaEvent;

    fn initial() -> Self {
        Self {
            registries: BTreeSet::new(),
        }
    }

    fn apply(mut self, event: &Self::Event) -> Self {
        let IssuerTelQuotaEvent::RegistryCharged { registry_said } = event;
        self.registries.insert(registry_said.clone());
        self
    }
}

/// Charge the creation of one registry to its issuer. Charging the same registry again costs
/// nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChargeRegistryCreation {
    /// The registry being created.
    pub registry_said: EventSaid,
    /// Most registries this hub hosts for one issuer.
    pub max_registries_per_issuer: NonZeroU32,
}

/// One issuer's registry quota.
#[aggregate(state = IssuerTelQuotaState, error = TelRegistryRefusal, id = IssuerTelQuotaId)]
pub struct IssuerTelQuotaEntity;

impl Handle<ChargeRegistryCreation> for IssuerTelQuotaEntity {
    fn handle(
        state: &IssuerTelQuotaState,
        charge: ChargeRegistryCreation,
    ) -> Result<Option<Events<IssuerTelQuotaEvent>>, TelRegistryRefusal> {
        if state.registries().contains(&charge.registry_said) {
            return Ok(None);
        }
        // A quota past the address space is one no set of registries can reach.
        let quota = usize::try_from(charge.max_registries_per_issuer.get()).unwrap_or(usize::MAX);
        if state.registries().len() >= quota {
            return Err(TelRegistryRefusal::QuotaExceeded);
        }
        Ok(Some(events![IssuerTelQuotaEvent::RegistryCharged {
            registry_said: charge.registry_said,
        }]))
    }
}
