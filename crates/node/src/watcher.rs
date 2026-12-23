//! Watcher role configuration (`DuplicityEntity`, `WatcherWorker`, `WatcherIngress`,
//! and `WitnessSyncCoordinator`).

use std::time::Duration;

use bombay::MailboxCapacity;

use crate::storage::DEFAULT_IDLE_PASSIVATION;

/// Default maximum concurrent watcher standing queries in flight.
pub const DEFAULT_WATCHER_IN_FLIGHT: usize = 64;

/// Configuration for the watcher role on a `selo-node`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatcherRoleConfig {
    /// Idle passivation delay for quiescent [`selo_actors::DuplicityEntity`] instances.
    pub idle_passivate_after: Duration,
    /// Maximum concurrent standing queries in flight.
    pub in_flight: MailboxCapacity,
}

impl WatcherRoleConfig {
    /// Standard production defaults for a watcher node.
    #[must_use]
    pub fn standard() -> Self {
        let in_flight = MailboxCapacity::new(DEFAULT_WATCHER_IN_FLIGHT).unwrap_or_default();
        Self {
            idle_passivate_after: DEFAULT_IDLE_PASSIVATION,
            in_flight,
        }
    }
}
