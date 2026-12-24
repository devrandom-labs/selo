//! Relay role configuration (`DeviceMailboxActor`, `MailboxWorker`, `FjallRelayQueue`,
//! and 3-slice multi-org `MailboxQuotaPolicy`).

use std::future::{Future, ready};

use bombay::MailboxCapacity;
use bombay::actors::external::{Outcome, Service};
use bombay::prelude::VirtualActorPolicy;
use selo_actors::{AnnounceWake, MailboxQuotaPolicy, StoreFault};

/// Local-only wake announcer used when a node runs without a mesh topic publisher.
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalSilentWakeAnnouncer;

impl Service<AnnounceWake, StoreFault> for LocalSilentWakeAnnouncer {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _announcer: Self,
        _operation: AnnounceWake,
    ) -> impl Future<Output = Outcome<AnnounceWake, StoreFault>> + Send + 'static {
        ready(Outcome::Completed(()))
    }
}

/// Default maximum concurrent mailbox operations in flight.
pub const DEFAULT_RELAY_IN_FLIGHT: usize = 128;

/// Configuration for the relay role on a `selo-node`.
#[derive(Clone, Debug)]
pub struct RelayRoleConfig {
    /// Three-slice per-device mailbox quota policy (`Owner / Trusted / Open`).
    pub quota_policy: MailboxQuotaPolicy,
    /// Virtual-actor lifecycle policy for keyed [`selo_actors::DeviceMailboxActor`]s.
    pub virtual_actor_policy: VirtualActorPolicy,
    /// Maximum concurrent mailbox operations in flight.
    pub in_flight: MailboxCapacity,
}

impl RelayRoleConfig {
    /// Standard production defaults for a relay node.
    #[must_use]
    pub fn standard() -> Self {
        let in_flight = MailboxCapacity::new(DEFAULT_RELAY_IN_FLIGHT).unwrap_or_default();
        Self {
            quota_policy: MailboxQuotaPolicy::default(),
            virtual_actor_policy: VirtualActorPolicy::standard(),
            in_flight,
        }
    }
}
