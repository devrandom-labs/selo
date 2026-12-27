//! Single multi-role pure-meshed Bombay node for Selo infrastructure (HLD §2).
//!
//! `selo-node` runs `bombay-rs` with `durable` + `remote` and **zero HTTP/Axum**:
//! cloud nodes run one isolated role per process/DB/key (`--role witness`,
//! `--role registrar`, `--role relay`, `--role watcher`), while personal
//! Desktop hubs and single-box self-hosters combine roles cleanly on one
//! `Durability::SyncAll` Fjall event store and companion [`SideTables`].

pub mod cli;
pub mod daemon;
mod external_replay_sweep;
mod fjall_escrow;
mod fjall_oauth_grants;
mod fjall_receipts;
mod fjall_relay;
mod hub;
mod instruments;
mod kms_custody;
pub mod mesh_directory;
mod oauth_grant_rules;
#[cfg(feature = "postgres")]
pub mod postgres;
mod readiness;
pub mod registrar;
pub mod relay;
pub mod roles;
mod side_tables;
mod storage;
mod telemetry;
pub mod watcher;
pub mod witness;

pub use cli::{
    CliAction, CliError, DaemonCliConfig, MigrationMode, NetworkMode, NodeRoleProfile, PostgresUrl,
    SignerSource, StoreTarget, WitnessSignerTarget, action_from_matches, build_cli_command,
    parse_cli_from,
};
pub use daemon::{DaemonError, ValidatedNodeSummary, run_daemon, validate_daemon_config};
pub use external_replay_sweep::{ExternalReplaySweep, ExternalReplaySweepActor};
pub use fjall_escrow::FjallEscrowStore;
pub use fjall_oauth_grants::FjallOAuthGrantStore;
pub use fjall_receipts::FjallReceiptStore;
pub use fjall_relay::FjallRelayQueue;
pub use hub::{
    DEFAULT_EXTERNAL_REPLAY_SWEEP_INTERVAL, DEFAULT_GATEWAY_IN_FLIGHT,
    DEFAULT_MAX_REGISTRIES_PER_ISSUER, DEFAULT_OAUTH_GRANT_LIMITS, DEFAULT_OAUTH_SWEEP_INTERVAL,
    GatewayServicesConfig, HubDurability, HubNodeConfig, HubShutdownError, HubStartupError,
    LocalHub, LocalHubNode, MeshedHub, MeshedHubNode, RoutingMode, WitnessPoolKels,
    start_local_hub, start_meshed_hub, start_meshed_hub_with_directory,
};
pub use kms_custody::{
    ConfiguredWitnessSigner, CustodyWatch, DEFAULT_CUSTODY_PROBE_INTERVAL, KmsCustodyError,
    KmsCustodyProbe, KmsCustodyStanding, KmsHealthCheck, KmsHealthProbeActor, KmsStandingChanged,
    NothingWaiting, RecoveryWaker, StandingReaction, UdsKmsConfig, UdsKmsRawCustody,
    WitnessKeyCustody,
};
#[cfg(feature = "gcp-kms")]
pub use kms_custody::{GcpKmsConfig, GcpKmsRawCustody};
pub use mesh_directory::{
    CommitVerifiedLayers, DeviceWithdrawalCoordinator, DirectoryRefreshActor,
    DirectoryRefreshResult, DirectoryRefresherHandle, DirectorySyncWorker,
    DirectoryWithdrawalOutcome, FileDelegationSource, FjallMeshDirectoryStore, GrantBundleError,
    HintSenderSlot, IssueGrantSpec, KelPersistOutcome, LiveDeviceControllers, LiveDirectoryConfig,
    LiveDirectoryEntry, LiveKeyDirectory, LoadedDirectoryState, MeshDirectoryActor,
    MeshDirectoryHandle, MeshDirectorySnapshot, MeshDirectoryWriter, NodeAuthorityConfig,
    NodeMeshAuthority, PendingDeviceTombstone, PersistedVerifiedKel, QuorumRegistrarKeyStates,
    SignedGrantBundle, SignedGrantChainRecord, TerminalDeviceRevocation, TopicIssuerRecord,
    UnknownAidHint, UnknownAidHintActor, encode_grant_chain, issue_signed_grant,
    reconcile_bada_withdrawals_on_startup, save_grant_bundle, unix_authority_now,
};
pub use readiness::{
    ReadinessError, ReadinessFault, ReadinessGate, ReadinessHost, StartedReadiness,
};
pub use registrar::RegistrarRoleConfig;
pub use relay::{LocalSilentWakeAnnouncer, RelayRoleConfig};
pub use roles::{
    DedicatedWitnessConfig, MeshedServiceHub, MeshedServiceHubNode, MeshedWitness,
    MeshedWitnessNode, RoleDirectoryWiring, ServiceHubConfig, start_meshed_service_hub,
    start_meshed_witness,
};
pub use side_tables::{SideTableFault, SideTables};
pub use storage::{
    BADA_DIRECTORY_STREAM_FAMILY, DEFAULT_IDLE_PASSIVATION, DEFAULT_KEL_SNAPSHOT_CADENCE,
    DUPLICITY_STREAM_FAMILY, HANDLE_STREAM_FAMILY, KEL_STREAM_FAMILY, NodeDurability,
    NodeStorageFault, NodeStorageLayout, bada_directory_hosting, duplicity_hosting, handle_hosting,
    kel_hosting,
};
pub use telemetry::{
    EndpointUrlError, OtlpTelemetryConfig, OtlpTelemetryError, OtlpTelemetryGuard,
    init_otlp_telemetry,
};
pub use watcher::WatcherRoleConfig;
pub use witness::{
    DEFAULT_ESCROW_LIMITS, DEFAULT_ESCROW_SWEEP_INTERVAL, DEFAULT_KEL_EVENT_LIMIT,
    DEFAULT_WITNESS_IN_FLIGHT, EscrowSweepActor, EscrowSweepCounters, EscrowSweeperHandle,
    FjallWitnessService, LocalSilentReceiptAnnouncer, NodeWitnessService, SweptEscrow,
    WitnessRoleConfig, compose_witness_service, fjall_witness_service,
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
