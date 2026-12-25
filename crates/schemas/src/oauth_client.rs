//! OAuth client registration.

use alloc::string::String;
use alloc::vec::Vec;

use keri_codec::SerializedAcdc;
use keri_events::Identifier;
use keri_events::acdc::Acdc;

use crate::attributes::{AttributeBlock, refuse_rules};
use crate::catalog::{SeloSchemaKind, StandardSchema};
use crate::edges::refuse_edges;
use crate::error::SchemaCodecError;
use crate::json_object::JsonObjectWriter;
use crate::mint::AcdcMintOptions;

const SCHEMA: StandardSchema = StandardSchema::Selo(SeloSchemaKind::OAuthClient);
const MEMBERS: [&str; 8] = [
    "d",
    "u",
    "i",
    "dt",
    "client_id",
    "redirect_uris",
    "token_binding",
    "grant_types",
];

/// How a client's access tokens are bound to it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientTokenBindingPolicy {
    /// Every token is bound to a `DPoP` key (RFC 9449).
    DpopRequired,
}

impl ClientTokenBindingPolicy {
    const fn wire_name(self) -> &'static str {
        match self {
            Self::DpopRequired => "DpopRequired",
        }
    }

    fn from_wire(name: &str) -> Option<Self> {
        (name == Self::DpopRequired.wire_name()).then_some(Self::DpopRequired)
    }
}

/// Registers an OAuth client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeloOAuthClientAcdc {
    /// Identifier that acts as the client.
    pub subject_aid: Identifier<'static>,
    /// RFC 3339 issuance time.
    pub issued_at: String,
    /// OAuth `client_id`.
    pub client_id: String,
    /// Redirect URIs the client may use; at least one.
    pub redirect_uris: Vec<String>,
    /// How the client's tokens are bound.
    pub token_binding: ClientTokenBindingPolicy,
    /// OAuth grant types the client may use; at least one.
    pub grant_types: Vec<String>,
}

impl SeloOAuthClientAcdc {
    /// Mint the credential.
    ///
    /// # Errors
    /// Returns [`SchemaCodecError::MalformedAttributes`] for an empty text or list or an
    /// issuance time that is not RFC 3339, and [`SchemaCodecError::Codec`] if the
    /// upstream builder refuses the credential.
    pub fn build_acdc(
        &self,
        options: &AcdcMintOptions,
    ) -> Result<SerializedAcdc, SchemaCodecError> {
        let attributes = JsonObjectWriter::new()
            .timestamp("dt", &self.issued_at)?
            .text("client_id", &self.client_id)?
            .texts("redirect_uris", &self.redirect_uris)?
            .text("token_binding", self.token_binding.wire_name())?
            .texts("grant_types", &self.grant_types)?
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
            client_id: attributes.text("client_id")?,
            redirect_uris: attributes.texts("redirect_uris")?,
            token_binding: ClientTokenBindingPolicy::from_wire(&attributes.text("token_binding")?)
                .ok_or(SchemaCodecError::MalformedAttributes)?,
            grant_types: attributes.texts("grant_types")?,
        })
    }
}
