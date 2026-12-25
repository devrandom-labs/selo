//! SAID-pinned official GLEIF vLEI / `ToIP` schemas and Selo enterprise ACDC schemas.
//!
//! [`SchemaCatalog`] holds the 14 schema documents. The `Selo*Acdc` types mint and read
//! credentials under six of them. Reading a credential does not verify it: signatures,
//! registry standing and authority are judged by `selo-verify`.
#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

mod attributes;
mod capability_grant;
mod catalog;
mod designated_aliases;
mod edges;
mod error;
mod idp_bridge;
mod json_object;
mod mint;
mod oauth_client;
mod org_role;
mod organization;
mod qualified_text;
mod timestamp;

pub use capability_grant::SeloCapabilityGrantAcdc;
pub use catalog::{GleifSchemaKind, SchemaCatalog, SeloSchemaKind, StandardSchema};
pub use designated_aliases::{DesignatedAliasesVisibility, SeloDesignatedAliasesAcdc};
pub use error::SchemaCodecError;
pub use idp_bridge::SeloIdpBridgeAttestationAcdc;
pub use mint::AcdcMintOptions;
pub use oauth_client::{ClientTokenBindingPolicy, SeloOAuthClientAcdc};
pub use org_role::{OrgRoleKind, SeloOrgRoleAcdc};
pub use organization::SeloOrganizationAcdc;
pub use selo_verify::{
    DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID, DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID,
    GLEIF_ECR_AUTH_SCHEMA_SAID, GLEIF_ECR_SCHEMA_SAID, GLEIF_EXTERNAL_ROOT_AID,
    GLEIF_INTERNAL_ROOT_AID, GLEIF_IXBRL_ATTESTATION_SCHEMA_SAID, GLEIF_LEGAL_ENTITY_SCHEMA_SAID,
    GLEIF_OOR_AUTH_SCHEMA_SAID, GLEIF_OOR_SCHEMA_SAID, GLEIF_QVI_SCHEMA_SAID,
    SELO_CAPABILITY_GRANT_SCHEMA_SAID, SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID,
    SELO_OAUTH_CLIENT_SCHEMA_SAID, SELO_ORG_ROLE_SCHEMA_SAID, SELO_ORGANIZATION_SCHEMA_SAID,
};
