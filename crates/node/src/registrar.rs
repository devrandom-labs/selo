//! Registrar role configuration (`HandleEntity`, `BadaDirectoryEntity`, `RegistrarWorker`,
//! and `RegistrarIngress`).

use std::num::NonZeroU32;
use std::time::Duration;

use bombay::MailboxCapacity;
use selo_actors::DirectoryEntryLimit;

use crate::storage::DEFAULT_IDLE_PASSIVATION;

/// Default maximum concurrent registrar operations in flight.
pub const DEFAULT_REGISTRAR_IN_FLIGHT: usize = 64;

/// Default maximum BADA directory entries kept per controller.
pub const DEFAULT_DIRECTORY_ENTRY_LIMIT: u32 = 256;

/// Configuration for the registrar role on a `selo-node`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrarRoleConfig {
    /// Maximum directory entries kept per controller.
    pub directory_entry_limit: DirectoryEntryLimit,
    /// Idle passivation delay for quiescent handle and directory aggregates.
    pub idle_passivate_after: Duration,
    /// Maximum concurrent registrar operations in flight.
    pub in_flight: MailboxCapacity,
}

impl RegistrarRoleConfig {
    /// Standard production defaults for a registrar node.
    #[must_use]
    pub fn standard() -> Self {
        let entry_limit = NonZeroU32::new(DEFAULT_DIRECTORY_ENTRY_LIMIT).map_or(
            DirectoryEntryLimit::new(NonZeroU32::MIN),
            DirectoryEntryLimit::new,
        );
        let in_flight = MailboxCapacity::new(DEFAULT_REGISTRAR_IN_FLIGHT).unwrap_or_default();
        Self {
            directory_entry_limit: entry_limit,
            idle_passivate_after: DEFAULT_IDLE_PASSIVATION,
            in_flight,
        }
    }
}
