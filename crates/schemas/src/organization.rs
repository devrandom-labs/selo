//! Organization credential.

use alloc::string::String;

use keri_codec::SerializedAcdc;
use keri_events::Identifier;
use keri_events::acdc::Acdc;

use crate::attributes::{AttributeBlock, refuse_rules};
use crate::catalog::{SeloSchemaKind, StandardSchema};
use crate::edges::refuse_edges;
use crate::error::SchemaCodecError;
use crate::json_object::JsonObjectWriter;
use crate::mint::AcdcMintOptions;

const SCHEMA: StandardSchema = StandardSchema::Selo(SeloSchemaKind::Organization);
const MEMBERS: [&str; 7] = [
    "d",
    "u",
    "i",
    "dt",
    "org_slug",
    "display_name",
    "primary_domain",
];

/// Names an organization and the identifier that acts for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeloOrganizationAcdc {
    /// Identifier of the organization.
    pub subject_aid: Identifier<'static>,
    /// RFC 3339 issuance time.
    pub issued_at: String,
    /// Short name used in paths.
    pub org_slug: String,
    /// Name shown to people.
    pub display_name: String,
    /// Main DNS domain.
    pub primary_domain: String,
}

impl SeloOrganizationAcdc {
    /// Mint the credential.
    ///
    /// # Errors
    /// Returns [`SchemaCodecError::MalformedAttributes`] for an empty text or an issuance
    /// time that is not RFC 3339, and [`SchemaCodecError::Codec`] if the upstream
    /// builder refuses the credential.
    pub fn build_acdc(
        &self,
        options: &AcdcMintOptions,
    ) -> Result<SerializedAcdc, SchemaCodecError> {
        let attributes = JsonObjectWriter::new()
            .timestamp("dt", &self.issued_at)?
            .text("org_slug", &self.org_slug)?
            .text("display_name", &self.display_name)?
            .text("primary_domain", &self.primary_domain)?
            .finish();
        options.mint_targeted(SCHEMA, &self.subject_aid, &attributes, None)
    }

    /// Read the credential from `acdc`.
    ///
    /// # Errors
    /// Returns [`SchemaCodecError::WrongSchema`] for another schema,
    /// [`SchemaCodecError::MalformedAttributes`] for compacted, missing, unknown or
    /// malformed attributes, a rules section or no registry, and
    /// [`SchemaCodecError::MalformedEdges`] if there is an edge section.
    pub fn from_acdc(acdc: &Acdc<'_>) -> Result<Self, SchemaCodecError> {
        let attributes = AttributeBlock::open(acdc, SCHEMA, &MEMBERS)?;
        refuse_edges(acdc)?;
        refuse_rules(acdc)?;
        Ok(Self {
            subject_aid: attributes.identifier("i")?,
            issued_at: attributes.timestamp("dt")?,
            org_slug: attributes.text("org_slug")?,
            display_name: attributes.text("display_name")?,
            primary_domain: attributes.text("primary_domain")?,
        })
    }
}
