//! Durable aggregates of the transaction event log registry.
//!
//! Three streams keep every aggregate's state bounded: an issuer's quota lists the registries
//! it created, a credential's stream holds its two events, and a registry's stream indexes
//! every frame for readers while its state holds only the inception and the head.

mod credential;
mod offered;
mod quota;
mod registry;
mod stream_key;

pub use self::credential::{
    CommitCredentialFrame, CredentialStatusEntity, CredentialStatusEvent, CredentialStatusState,
    TelCredentialAggregateId,
};
pub(crate) use self::offered::{OfferedTelEvent, anchor_stands, sealed_coordinate};
pub use self::quota::{
    ChargeRegistryCreation, IssuerTelQuotaEntity, IssuerTelQuotaEvent, IssuerTelQuotaId,
    IssuerTelQuotaState,
};
pub(crate) use self::registry::verified_inception;
pub use self::registry::{
    AdvanceBlindableRegistry, BlindableRecoveryBase, HostedRegistryState, HostedTelRegistry,
    InceptTelRegistry, IndexCredentialFrame, TelRegistryAggregateId, TelRegistryEntity,
    TelRegistryEvent, TelRegistryState,
};

/// Stream family [`IssuerTelQuotaEntity`] is hosted under.
pub const TEL_QUOTA_STREAM_FAMILY: &str = "selo-tel-quota";

/// Stream family [`CredentialStatusEntity`] is hosted under.
pub const TEL_CREDENTIAL_STREAM_FAMILY: &str = "selo-tel-cred";

/// Stream family [`TelRegistryEntity`] is hosted under, which a range read addresses directly.
pub const TEL_REGISTRY_STREAM_FAMILY: &str = "selo-tel";
