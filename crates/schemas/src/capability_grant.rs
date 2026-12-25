//! Capability grant limited by caveats.

use alloc::string::String;

use keri_codec::{EdgeRule, SerializedAcdc};
use keri_events::Identifier;
use keri_events::acdc::Acdc;
use selo_verify::CaveatSet;

use crate::attributes::{AttributeBlock, refuse_rules};
use crate::catalog::{SeloSchemaKind, StandardSchema};
use crate::edges::{require_authority, require_authority_schema, sole_edge};
use crate::error::SchemaCodecError;
use crate::json_object::JsonObjectWriter;
use crate::mint::AcdcMintOptions;

const SCHEMA: StandardSchema = StandardSchema::Selo(SeloSchemaKind::CapabilityGrant);
const AUTHORITY_EDGE: &str = "authority";
const MEMBERS: [&str; 5] = ["d", "u", "i", "dt", "caveats"];

/// Lets its subject act within a set of caveats.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeloCapabilityGrantAcdc {
    /// Holder of the capability.
    pub subject_aid: Identifier<'static>,
    /// RFC 3339 issuance time.
    pub issued_at: String,
    /// Limits of the capability.
    pub caveats: CaveatSet,
    /// Edge labelled `authority` to the credential this grant passes on, or `None` if the
    /// issuer grants on its own authority.
    ///
    /// It names the target's schema, which has to be one of
    /// [`selo_verify::AUTHORITY_SCHEMA_SAIDS`], and draws authority from it (`I2I` or `DI2I`).
    /// The published schema would also permit `NI2I`; Selo is stricter.
    pub authority_edge: Option<EdgeRule<'static>>,
}

impl SeloCapabilityGrantAcdc {
    /// Mint the credential.
    ///
    /// # Errors
    /// Returns [`SchemaCodecError::Caveat`] for caveats no request could satisfy,
    /// [`SchemaCodecError::MalformedAttributes`] for an issuance time that is not RFC 3339,
    /// [`SchemaCodecError::MalformedEdges`] for an edge with another label, the operator
    /// `NI2I` or no authority-bearing schema, and [`SchemaCodecError::Codec`] if the upstream
    /// builder refuses the credential.
    pub fn build_acdc(
        &self,
        options: &AcdcMintOptions,
    ) -> Result<SerializedAcdc, SchemaCodecError> {
        let edge = self.authority_edge.as_ref();
        if let Some(edge) = edge {
            if edge.label() != AUTHORITY_EDGE {
                return Err(SchemaCodecError::MalformedEdges);
            }
            require_authority(edge.operator())?;
            require_authority_schema(edge)?;
        }
        // `encode_json_value` applies `CaveatSet::validate_for_mint`.
        let caveats = self
            .caveats
            .encode_json_value()
            .map_err(SchemaCodecError::Caveat)?;
        let attributes = JsonObjectWriter::new()
            .timestamp("dt", &self.issued_at)?
            .json("caveats", &caveats)
            .finish();
        options.mint_targeted(SCHEMA, &self.subject_aid, &attributes, edge)
    }

    /// Read the credential from `acdc`.
    ///
    /// # Errors
    /// Returns [`SchemaCodecError::WrongSchema`] for another schema,
    /// [`SchemaCodecError::MalformedAttributes`] for compacted, missing, unknown or
    /// malformed attributes, a rules section or no registry, [`SchemaCodecError::Caveat`] for
    /// caveats that do not decode, and [`SchemaCodecError::MalformedEdges`] if there is an
    /// edge section that is compacted or holds anything but one `authority` edge fit to mint.
    pub fn from_acdc(acdc: &Acdc<'_>) -> Result<Self, SchemaCodecError> {
        let attributes = AttributeBlock::open(acdc, SCHEMA, &MEMBERS)?;
        refuse_rules(acdc)?;
        let caveats = CaveatSet::from_attributes_view(attributes.view())
            .map_err(SchemaCodecError::Caveat)?
            .ok_or(SchemaCodecError::MalformedAttributes)?;
        let authority_edge = acdc
            .edges()
            .map(|section| sole_edge(section, AUTHORITY_EDGE))
            .transpose()?;
        if let Some(edge) = &authority_edge {
            require_authority_schema(edge)?;
        }
        Ok(Self {
            subject_aid: attributes.identifier("i")?,
            issued_at: attributes.timestamp("dt")?,
            caveats,
            authority_edge,
        })
    }
}
