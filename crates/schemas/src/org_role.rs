//! Role of a member within an organization.

use alloc::string::String;
use alloc::vec::Vec;

use keri_codec::{EdgeOperator, EdgeRule, SerializedAcdc};
use keri_events::acdc::Acdc;
use keri_events::{Identifier, Said};
use selo_verify::SELO_ORGANIZATION_SCHEMA_SAID;

use crate::attributes::{AttributeBlock, refuse_rules};
use crate::catalog::{SeloSchemaKind, StandardSchema};
use crate::edges::{require_authority, sole_edge};
use crate::error::SchemaCodecError;
use crate::json_object::JsonObjectWriter;
use crate::mint::AcdcMintOptions;
use crate::qualified_text::{identifier_text, parse_said};

const SCHEMA: StandardSchema = StandardSchema::Selo(SeloSchemaKind::OrgRole);
const ORGANIZATION_EDGE: &str = "org";
const MEMBERS: [&str; 8] = [
    "d",
    "u",
    "i",
    "dt",
    "org_aid",
    "role_kind",
    "role_slugs",
    "workspace_scope",
];

/// Whether a role is an office of the organization or an engagement with it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrgRoleKind {
    /// Office of the organization, such as a director.
    OfficialOrganizationalRole,
    /// Role within one engagement, such as an auditor.
    EngagementContextRole,
}

impl OrgRoleKind {
    const fn wire_name(self) -> &'static str {
        match self {
            Self::OfficialOrganizationalRole => "OfficialOrganizationalRole",
            Self::EngagementContextRole => "EngagementContextRole",
        }
    }

    fn from_wire(name: &str) -> Option<Self> {
        [
            Self::OfficialOrganizationalRole,
            Self::EngagementContextRole,
        ]
        .into_iter()
        .find(|kind| kind.wire_name() == name)
    }
}

/// Gives a member one or more roles in an organization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeloOrgRoleAcdc {
    /// Member who holds the roles.
    pub subject_aid: Identifier<'static>,
    /// RFC 3339 issuance time.
    pub issued_at: String,
    /// Identifier of the organization.
    pub org_aid: Identifier<'static>,
    /// Kind of the roles.
    pub role_kind: OrgRoleKind,
    /// Names of the roles; at least one.
    pub role_slugs: Vec<String>,
    /// Workspace the roles are limited to, if any.
    pub workspace_scope: Option<String>,
    /// SAID of the organization credential the roles rest on.
    pub org_credential_said: Said<'static>,
    /// How the issuer relates to the organization: `I2I` or `DI2I`.
    pub edge_operator: EdgeOperator,
}

impl SeloOrgRoleAcdc {
    /// Mint the credential.
    ///
    /// # Errors
    /// Returns [`SchemaCodecError::MalformedAttributes`] for an empty text, no role or an
    /// issuance time that is not RFC 3339,
    /// [`SchemaCodecError::MalformedEdges`] for the operator `NI2I`, and
    /// [`SchemaCodecError::Codec`] if the upstream builder refuses the credential.
    pub fn build_acdc(
        &self,
        options: &AcdcMintOptions,
    ) -> Result<SerializedAcdc, SchemaCodecError> {
        require_authority(Some(self.edge_operator))?;
        let mut attributes = JsonObjectWriter::new()
            .timestamp("dt", &self.issued_at)?
            .text("org_aid", &identifier_text(&self.org_aid))?
            .text("role_kind", self.role_kind.wire_name())?
            .texts("role_slugs", &self.role_slugs)?;
        if let Some(scope) = &self.workspace_scope {
            attributes = attributes.text("workspace_scope", scope)?;
        }
        let organization_schema =
            parse_said(SELO_ORGANIZATION_SCHEMA_SAID).ok_or(SchemaCodecError::MalformedEdges)?;
        let edge = EdgeRule::new(ORGANIZATION_EDGE, self.org_credential_said.clone())
            .with_schema(organization_schema)
            .with_operator(self.edge_operator);
        options.mint_targeted(SCHEMA, &self.subject_aid, &attributes.finish(), Some(&edge))
    }

    /// Read the credential from `acdc`.
    ///
    /// An omitted edge operator reads as `I2I`: that is what ACDC gives an edge to a
    /// credential with an issuee, and an organization credential always has one.
    ///
    /// # Errors
    /// Returns [`SchemaCodecError::WrongSchema`] for another schema,
    /// [`SchemaCodecError::MalformedAttributes`] for compacted, missing, unknown or
    /// malformed attributes, a rules section or no registry, and
    /// [`SchemaCodecError::MalformedEdges`] unless the only edge is a disclosed `org` edge to
    /// an organization credential.
    pub fn from_acdc(acdc: &Acdc<'_>) -> Result<Self, SchemaCodecError> {
        let attributes = AttributeBlock::open(acdc, SCHEMA, &MEMBERS)?;
        refuse_rules(acdc)?;
        let edge = acdc
            .edges()
            .ok_or(SchemaCodecError::MalformedEdges)
            .and_then(|section| sole_edge(section, ORGANIZATION_EDGE))?;
        if edge.schema().map(|schema| schema.to_qb64()).as_deref()
            != Some(SELO_ORGANIZATION_SCHEMA_SAID)
        {
            return Err(SchemaCodecError::MalformedEdges);
        }
        Ok(Self {
            subject_aid: attributes.identifier("i")?,
            issued_at: attributes.timestamp("dt")?,
            org_aid: attributes.identifier("org_aid")?,
            role_kind: OrgRoleKind::from_wire(&attributes.text("role_kind")?)
                .ok_or(SchemaCodecError::MalformedAttributes)?,
            role_slugs: attributes.texts("role_slugs")?,
            workspace_scope: attributes.optional_text("workspace_scope")?,
            org_credential_said: edge.node().clone(),
            edge_operator: edge.operator().unwrap_or(EdgeOperator::I2I),
        })
    }
}
