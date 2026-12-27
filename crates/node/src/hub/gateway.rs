//! What a hub serves to gateways and issuers beyond witnessing: transaction event logs, OAuth
//! grant records, and mail from senders outside the mesh.

use std::collections::BTreeSet;
use std::num::{NonZeroU16, NonZeroU32};
use std::time::Duration;

use bombay::MailboxCapacity;
use bombay::actors::external::{Outcome, Service};
use bombay::remote::MeshIdentity;
use selo_actors::{
    KelResolutionError, OAuthGrantLimits, ResolveIssuerVerifiedKel, ResolveSenderVerifiedKel,
    ResolvedIssuerKel, ResolvedSenderKel, ResolvedWitnessKel, StoreFault, WitnessPoolClient,
};
use selo_core::{ControllerAid, InfraNodeAid};

use crate::storage::DEFAULT_IDLE_PASSIVATION;

const fn non_zero(count: u32) -> NonZeroU32 {
    match NonZeroU32::new(count) {
        Some(count) => count,
        None => NonZeroU32::MIN,
    }
}

/// Default most registries a hub hosts for one issuer.
pub const DEFAULT_MAX_REGISTRIES_PER_ISSUER: NonZeroU32 = non_zero(64);

/// Default most live OAuth grant records a hub holds, in each table and for one client.
pub const DEFAULT_OAUTH_GRANT_LIMITS: OAuthGrantLimits = OAuthGrantLimits {
    max_par_requests: non_zero(10_000),
    max_auth_codes: non_zero(10_000),
    max_consumed_challenges: non_zero(100_000),
    max_dpop_jtis: non_zero(100_000),
    max_device_flows: non_zero(10_000),
    max_vlei_presentations: non_zero(10_000),
    max_active_per_client: non_zero(1_000),
};

/// Default most transaction-event and OAuth grant operations a hub runs at once, per service.
pub const DEFAULT_GATEWAY_IN_FLIGHT: usize = 64;

/// Default time between two sweeps of expired OAuth grant records.
pub const DEFAULT_OAUTH_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Default time between two sweeps of external `exn`s whose replay window has closed.
pub const DEFAULT_EXTERNAL_REPLAY_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// What a hub serves to gateways and issuers, and whom it serves.
///
/// With no gateway named, every OAuth grant call and every externally proven delivery is
/// refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayServicesConfig {
    /// Gateways that may call the OAuth grant records and deliver external mail.
    pub gateway_aids: BTreeSet<InfraNodeAid>,
    /// Idle time after which a registry, credential or quota aggregate is passivated.
    pub idle_passivate_after: Duration,
    /// Most transaction-event and OAuth grant operations run at once, per service.
    pub in_flight: MailboxCapacity,
    /// Most registries the hub hosts for one issuer.
    pub max_registries_per_issuer: NonZeroU32,
    /// Most live OAuth grant records the hub holds.
    pub oauth_limits: OAuthGrantLimits,
    /// Time between two sweeps of expired OAuth grant records.
    pub oauth_sweep_interval: Duration,
    /// Time between two sweeps of external `exn`s whose replay window has closed.
    pub external_replay_sweep_interval: Duration,
    /// Fewest witnesses the log of a stranger sending external mail must name.
    pub min_external_sender_witnesses: NonZeroU16,
    /// Oldest an external sender's `exn` may be dated, in seconds before the hub's clock.
    pub max_exn_past_age_s: u64,
    /// Furthest ahead an external sender's `exn` may be dated, in seconds.
    pub max_exn_future_drift_s: u64,
}

impl GatewayServicesConfig {
    /// Defaults that serve no gateway.
    #[must_use]
    pub fn standard() -> Self {
        Self {
            gateway_aids: BTreeSet::new(),
            idle_passivate_after: DEFAULT_IDLE_PASSIVATION,
            in_flight: MailboxCapacity::new(DEFAULT_GATEWAY_IN_FLIGHT).unwrap_or_default(),
            max_registries_per_issuer: DEFAULT_MAX_REGISTRIES_PER_ISSUER,
            oauth_limits: DEFAULT_OAUTH_GRANT_LIMITS,
            oauth_sweep_interval: DEFAULT_OAUTH_SWEEP_INTERVAL,
            external_replay_sweep_interval: DEFAULT_EXTERNAL_REPLAY_SWEEP_INTERVAL,
            min_external_sender_witnesses: NonZeroU16::MIN,
            max_exn_past_age_s: 300,
            max_exn_future_drift_s: 60,
        }
    }
}

/// Key event logs resolved from the hub's witness pool: the issuers of transaction events,
/// and the senders of external mail.
///
/// A subject the witnesses do not know is answered `None`; a pool that cannot say is a
/// refusal.
pub struct WitnessPoolKels<Id: MeshIdentity + 'static> {
    pool: WitnessPoolClient<Id>,
}

impl<Id: MeshIdentity + 'static> Clone for WitnessPoolKels<Id> {
    fn clone(&self) -> Self {
        Self {
            pool: self.pool.clone(),
        }
    }
}

impl<Id: MeshIdentity + 'static> WitnessPoolKels<Id> {
    /// Resolve logs through `pool`.
    #[must_use]
    pub const fn new(pool: WitnessPoolClient<Id>) -> Self {
        Self { pool }
    }

    async fn resolved(
        &self,
        subject: &ControllerAid,
    ) -> Result<Option<ResolvedWitnessKel>, KelResolutionError> {
        match self.pool.resolve_verified_kel(subject).await {
            Ok(resolved) => Ok(Some(resolved)),
            Err(KelResolutionError::NotFound) => Ok(None),
            Err(refusal) => Err(refusal),
        }
    }
}

impl<Id: MeshIdentity + 'static> Service<ResolveIssuerVerifiedKel, StoreFault>
    for WitnessPoolKels<Id>
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        kels: Self,
        operation: ResolveIssuerVerifiedKel,
    ) -> Outcome<ResolveIssuerVerifiedKel, StoreFault> {
        match kels.resolved(&operation.issuer).await {
            Ok(resolved) => Outcome::Completed(resolved.map(|kel| ResolvedIssuerKel {
                verified: kel.verified,
                tail_status: kel.tail_status,
            })),
            Err(refusal) => Outcome::Rejected {
                operation,
                reason: StoreFault::new(refusal),
            },
        }
    }
}

impl<Id: MeshIdentity + 'static> Service<ResolveSenderVerifiedKel, StoreFault>
    for WitnessPoolKels<Id>
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        kels: Self,
        operation: ResolveSenderVerifiedKel,
    ) -> Outcome<ResolveSenderVerifiedKel, StoreFault> {
        match kels.resolved(&operation.sender).await {
            Ok(resolved) => Outcome::Completed(resolved.map(|kel| ResolvedSenderKel {
                verified: kel.verified,
                tail_status: kel.tail_status,
            })),
            Err(refusal) => Outcome::Rejected {
                operation,
                reason: StoreFault::new(refusal),
            },
        }
    }
}
