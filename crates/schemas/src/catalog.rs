//! The 14 standard schema documents, embedded byte for byte and named by SAID.

#[cfg(feature = "jsonschema")]
use keri_codec::VerifiedSchema;
use keri_codec::{JsonLimits, SaidPinnedSchema, SchemaError};
use selo_verify::{
    DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID, DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID,
    GLEIF_ECR_AUTH_SCHEMA_SAID, GLEIF_ECR_SCHEMA_SAID, GLEIF_IXBRL_ATTESTATION_SCHEMA_SAID,
    GLEIF_LEGAL_ENTITY_SCHEMA_SAID, GLEIF_OOR_AUTH_SCHEMA_SAID, GLEIF_OOR_SCHEMA_SAID,
    GLEIF_QVI_SCHEMA_SAID, SELO_CAPABILITY_GRANT_SCHEMA_SAID,
    SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID, SELO_OAUTH_CLIENT_SCHEMA_SAID,
    SELO_ORG_ROLE_SCHEMA_SAID, SELO_ORGANIZATION_SCHEMA_SAID,
};

/// Work limits for parsing one embedded schema document.
const SCHEMA_DOCUMENT_LIMITS: JsonLimits = JsonLimits::new(8_192, 64);

/// Official GLEIF vLEI and `ToIP` schemas.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GleifSchemaKind {
    /// Qualified vLEI Issuer credential.
    QualifiedVleiIssuer,
    /// Legal Entity vLEI credential.
    LegalEntity,
    /// Authorization to issue an Official Organizational Role credential.
    OorAuthorization,
    /// Official Organizational Role credential.
    OfficialOrganizationalRole,
    /// Authorization to issue an Engagement Context Role credential.
    EcrAuthorization,
    /// Engagement Context Role credential.
    EngagementContextRole,
    /// Attestation of values in a verifiable iXBRL report.
    VerifiableIxbrlReportAttestation,
    /// Public attestation of an identifier's aliases.
    DesignatedAliasesPublic,
    /// Blinded attestation of an identifier's aliases.
    DesignatedAliasesPrivate,
}

/// Selo's own schemas.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SeloSchemaKind {
    /// Organization credential.
    Organization,
    /// Role of a member within an organization.
    OrgRole,
    /// Capability grant limited by caveats.
    CapabilityGrant,
    /// OAuth client registration.
    OAuthClient,
    /// Attestation that an identity provider authenticated a subject.
    IdpBridgeAttestation,
}

/// One of the 14 schemas in the [`SchemaCatalog`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum StandardSchema {
    /// Official GLEIF or `ToIP` schema.
    Gleif(GleifSchemaKind),
    /// Selo schema.
    Selo(SeloSchemaKind),
}

impl StandardSchema {
    /// Every standard schema, in declaration order.
    pub const ALL: [Self; 14] = [
        Self::Gleif(GleifSchemaKind::QualifiedVleiIssuer),
        Self::Gleif(GleifSchemaKind::LegalEntity),
        Self::Gleif(GleifSchemaKind::OorAuthorization),
        Self::Gleif(GleifSchemaKind::OfficialOrganizationalRole),
        Self::Gleif(GleifSchemaKind::EcrAuthorization),
        Self::Gleif(GleifSchemaKind::EngagementContextRole),
        Self::Gleif(GleifSchemaKind::VerifiableIxbrlReportAttestation),
        Self::Gleif(GleifSchemaKind::DesignatedAliasesPublic),
        Self::Gleif(GleifSchemaKind::DesignatedAliasesPrivate),
        Self::Selo(SeloSchemaKind::Organization),
        Self::Selo(SeloSchemaKind::OrgRole),
        Self::Selo(SeloSchemaKind::CapabilityGrant),
        Self::Selo(SeloSchemaKind::OAuthClient),
        Self::Selo(SeloSchemaKind::IdpBridgeAttestation),
    ];

    /// SAID of the schema document, in qualified Base64.
    #[must_use]
    pub const fn said_str(self) -> &'static str {
        match self {
            Self::Gleif(kind) => kind.said_str(),
            Self::Selo(kind) => kind.said_str(),
        }
    }

    /// The exact bytes the SAID commits to.
    #[must_use]
    pub const fn canonical_json_bytes(self) -> &'static [u8] {
        match self {
            Self::Gleif(kind) => kind.canonical_json_bytes(),
            Self::Selo(kind) => kind.canonical_json_bytes(),
        }
    }

    /// Check the document against its SAID and pin it, without a JSON Schema engine.
    ///
    /// # Errors
    /// Returns a [`SchemaError`] if the embedded document does not match its `$id`.
    pub fn pinned_schema(self) -> Result<SaidPinnedSchema, SchemaError> {
        SaidPinnedSchema::from_schema_bytes(self.canonical_json_bytes(), SCHEMA_DOCUMENT_LIMITS)
    }

    /// Check the document against its SAID and compile it as a JSON Schema.
    ///
    /// # Errors
    /// Returns a [`SchemaError`] if the embedded document does not match its `$id` or does not
    /// compile.
    #[cfg(feature = "jsonschema")]
    pub fn verified_schema(self) -> Result<VerifiedSchema, SchemaError> {
        VerifiedSchema::from_bytes(self.canonical_json_bytes(), SCHEMA_DOCUMENT_LIMITS)
    }
}

impl GleifSchemaKind {
    const fn said_str(self) -> &'static str {
        match self {
            Self::QualifiedVleiIssuer => GLEIF_QVI_SCHEMA_SAID,
            Self::LegalEntity => GLEIF_LEGAL_ENTITY_SCHEMA_SAID,
            Self::OorAuthorization => GLEIF_OOR_AUTH_SCHEMA_SAID,
            Self::OfficialOrganizationalRole => GLEIF_OOR_SCHEMA_SAID,
            Self::EcrAuthorization => GLEIF_ECR_AUTH_SCHEMA_SAID,
            Self::EngagementContextRole => GLEIF_ECR_SCHEMA_SAID,
            Self::VerifiableIxbrlReportAttestation => GLEIF_IXBRL_ATTESTATION_SCHEMA_SAID,
            Self::DesignatedAliasesPublic => DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID,
            Self::DesignatedAliasesPrivate => DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID,
        }
    }

    const fn canonical_json_bytes(self) -> &'static [u8] {
        match self {
            Self::QualifiedVleiIssuer => {
                include_bytes!("../schemas/EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao.json")
            }
            Self::LegalEntity => {
                include_bytes!("../schemas/ENPXp1vQzRF6JwIuS-mp2U8Uf1MoADoP_GqQ62VsDZWY.json")
            }
            Self::OorAuthorization => {
                include_bytes!("../schemas/EKA57bKBKxr_kN7iN5i7lMUxpMG-s19dRcmov1iDxz-E.json")
            }
            Self::OfficialOrganizationalRole => {
                include_bytes!("../schemas/EBNaNu-M9P5cgrnfl2Fvymy4E_jvxxyjb70PRtiANlJy.json")
            }
            Self::EcrAuthorization => {
                include_bytes!("../schemas/EH6ekLjSr8V32WyFbGe1zXjTzFs9PkTYmupJ9H65O14g.json")
            }
            Self::EngagementContextRole => {
                include_bytes!("../schemas/EEy9PkikFcANV1l7EHukCeXqrzT1hNZjGlUk7wuMO5jw.json")
            }
            Self::VerifiableIxbrlReportAttestation => {
                include_bytes!("../schemas/EMhvwOlyEJ9kN4PrwCpr9Jsv7TxPhiYveZ0oP3lJzdEi.json")
            }
            Self::DesignatedAliasesPublic => {
                include_bytes!("../schemas/EN6Oh5XSD5_q2Hgu-aqpdfbVepdpYpFlgz6zvJL5b_r5.json")
            }
            Self::DesignatedAliasesPrivate => {
                include_bytes!("../schemas/EDthuv3Zf67Y_Ly_wpVm8TUKaoVKxXUKCyAI9VeofR7X.json")
            }
        }
    }
}

impl SeloSchemaKind {
    const fn said_str(self) -> &'static str {
        match self {
            Self::Organization => SELO_ORGANIZATION_SCHEMA_SAID,
            Self::OrgRole => SELO_ORG_ROLE_SCHEMA_SAID,
            Self::CapabilityGrant => SELO_CAPABILITY_GRANT_SCHEMA_SAID,
            Self::OAuthClient => SELO_OAUTH_CLIENT_SCHEMA_SAID,
            Self::IdpBridgeAttestation => SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID,
        }
    }

    const fn canonical_json_bytes(self) -> &'static [u8] {
        match self {
            Self::Organization => {
                include_bytes!("../schemas/EG1pNEy1o_dK7AC8jToeXrCOoJlgR8W9YlXEmEuwHs8b.json")
            }
            Self::OrgRole => {
                include_bytes!("../schemas/EBku9ZoG9th8Sby4RDeNNGvHwMrISsNSd6QWs4uEoyDB.json")
            }
            Self::CapabilityGrant => {
                include_bytes!("../schemas/EGSxJP2ePCZZX-JGi7wpW1nP0C3rrWR-CVvUfR3_QaG2.json")
            }
            Self::OAuthClient => {
                include_bytes!("../schemas/EIO0tt9VOT318vYWaDcDvrAy9zm6QENXsD8v5unj0B25.json")
            }
            Self::IdpBridgeAttestation => {
                include_bytes!("../schemas/EBGXW7Fx9UCZBfIU_JEIQjFJlWEFMIukg-2NPV1jW11y.json")
            }
        }
    }
}

/// The standard schemas, one per SAID.
pub struct SchemaCatalog;

impl SchemaCatalog {
    /// Every standard schema, in declaration order.
    #[must_use]
    pub const fn all() -> &'static [StandardSchema; 14] {
        &StandardSchema::ALL
    }

    /// The schema `said` names, compared as exact text.
    #[must_use]
    pub fn by_said(said: &str) -> Option<StandardSchema> {
        Self::all()
            .iter()
            .copied()
            .find(|schema| schema.said_str() == said)
    }
}
