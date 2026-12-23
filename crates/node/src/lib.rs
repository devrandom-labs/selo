//! Single multi-role pure-meshed Bombay node for Selo infrastructure (HLD §2).
//!
//! `selo-node` runs `bombay-rs` with `durable` + `remote` and **zero HTTP/Axum**:
//! cloud nodes run one isolated role per process/DB/key (`--role witness`,
//! `--role registrar`, `--role relay`, `--role watcher`), while personal
//! Desktop hubs and single-box self-hosters combine roles cleanly.

mod fjall_escrow;
mod fjall_receipts;
mod fjall_relay;
mod side_tables;

pub use fjall_escrow::FjallEscrowStore;
pub use fjall_receipts::FjallReceiptStore;
pub use fjall_relay::FjallRelayQueue;
pub use side_tables::{SideTableFault, SideTables};

/// Witness role (`KelEntity` + `WitnessRpc` + event-driven `EscrowActor`).
pub mod witness {}

/// Registrar role (`HandleEntity` + `RegistrarRpc` + BADA `rpy` discovery).
pub mod registrar {}

/// Relay role (dumb E2EE bounded-TTL store-and-forward queue + `WakeSignal`).
pub mod relay {}

/// Watcher role (independent duplicity monitoring across witness pools, V0.3).
pub mod watcher {}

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
