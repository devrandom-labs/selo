//! Single multi-role pure-meshed Bombay node for Selo infrastructure (HLD §2).
//!
//! `selo-node` runs `bombay-rs` with `durable` + `remote` and **zero HTTP/Axum**:
//! cloud nodes run one isolated role per process/DB/key (`--role witness`,
//! `--role registrar`, `--role relay`, `--role watcher`), while personal
//! Desktop hubs and single-box self-hosters combine roles cleanly on one
//! `Durability::SyncAll` Fjall event store and companion [`SideTables`].

mod fjall_escrow;
mod fjall_receipts;
mod fjall_relay;
mod hub;
#[cfg(feature = "postgres")]
pub mod postgres;
pub mod registrar;
pub mod relay;
mod side_tables;
mod storage;
mod topic_slot;
pub mod watcher;
pub mod witness;

pub use fjall_escrow::FjallEscrowStore;
pub use fjall_receipts::FjallReceiptStore;
pub use fjall_relay::FjallRelayQueue;
pub use hub::{
    HubLifecycle, HubNodeConfig, HubShutdownError, HubStartupError, LocalHubNode, MeshedHubNode,
    RoutingMode, start_local_hub, start_meshed_hub,
};
pub use registrar::RegistrarRoleConfig;
pub use relay::RelayRoleConfig;
pub use side_tables::{SideTableFault, SideTables};
pub use storage::{
    BADA_DIRECTORY_STREAM_FAMILY, DEFAULT_IDLE_PASSIVATION, DEFAULT_KEL_SNAPSHOT_CADENCE,
    DUPLICITY_STREAM_FAMILY, HANDLE_STREAM_FAMILY, KEL_STREAM_FAMILY, NodeDurability,
    NodeStorageFault, NodeStorageLayout, bada_directory_hosting, duplicity_hosting, handle_hosting,
    kel_hosting,
};
pub use topic_slot::{
    DeferredReceiptAnnouncer, DeferredWakeAnnouncer, LocalSilentReceiptAnnouncer,
    LocalSilentWakeAnnouncer, ReceiptTopicSlot, TopicPublisherSlot, TopicSlotCommand,
    TopicSlotHandle, WakeTopicSlot,
};
pub use watcher::WatcherRoleConfig;
pub use witness::{
    DEFAULT_ESCROW_LIMITS, DEFAULT_ESCROW_SWEEP_INTERVAL, DEFAULT_KEL_EVENT_LIMIT,
    DEFAULT_WITNESS_IN_FLIGHT, EscrowSweepActions, EscrowSweepActor, EscrowSweepCommand,
    EscrowSweepCounters, EscrowSweeperHandle, FjallWitnessService, NodeWitnessService,
    PeriodicEscrowSweeper, WitnessRoleConfig, compose_witness_service, fjall_witness_service,
};

/// Operational roles selectable via `selo-node --role <role>[,<role>...]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum NodeRole {
    /// KERI witness: validates KELs, persists durably, and issues signed `rct` receipts.
    Witness,
    /// Handle and OOBI/BADA discovery registrar.
    Registrar,
    /// End-to-end-encrypted store-and-forward mailbox relay.
    Relay,
    /// Independent ambient duplicity watcher.
    Watcher,
    /// Mesh router forwarding traffic across LAN/WAN trust zones.
    Router,
}

/// Failure parsing CLI role configuration.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RoleParseError {
    /// Empty `--role` flag value.
    #[error("node role list must not be empty")]
    Empty,
    /// Unrecognized role token.
    #[error("unknown selo-node role: {0}")]
    Unknown(String),
}

/// Parse a comma-separated `--role` argument (`witness|registrar|relay|watcher|router|all`).
///
/// # Errors
/// Returns [`RoleParseError`] if the list is empty or contains an unknown role.
pub fn parse_roles(spec: &str) -> Result<Vec<NodeRole>, RoleParseError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(RoleParseError::Empty);
    }
    if trimmed == "all" {
        return Ok(vec![
            NodeRole::Witness,
            NodeRole::Registrar,
            NodeRole::Relay,
            NodeRole::Watcher,
            NodeRole::Router,
        ]);
    }
    let mut roles = Vec::new();
    for part in trimmed.split(',') {
        let role = match part.trim() {
            "witness" => NodeRole::Witness,
            "registrar" => NodeRole::Registrar,
            "relay" => NodeRole::Relay,
            "watcher" => NodeRole::Watcher,
            "router" => NodeRole::Router,
            other => return Err(RoleParseError::Unknown(other.to_owned())),
        };
        if !roles.contains(&role) {
            roles.push(role);
        }
    }
    Ok(roles)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_combined_desktop_hub_roles() {
        assert_eq!(
            parse_roles("witness,router"),
            Ok(vec![NodeRole::Witness, NodeRole::Router])
        );
    }

    #[test]
    fn parses_all_roles() {
        assert_eq!(parse_roles("all").map(|roles| roles.len()), Ok(5));
    }

    #[test]
    fn rejects_unknown_role() {
        assert_eq!(
            parse_roles("witness,http-gateway"),
            Err(RoleParseError::Unknown("http-gateway".to_owned()))
        );
    }
}
