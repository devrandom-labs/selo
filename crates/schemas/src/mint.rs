//! What every minted credential takes from its issuer, whatever its schema.

use cesr::core::primitives::Noncer;
use keri_codec::{AcdcBuilder, AcdcDisclosure, EdgeRule, SerializedAcdc};
use keri_events::{Identifier, Said};

use crate::catalog::StandardSchema;
use crate::error::SchemaCodecError;
use crate::qualified_text::parse_said;

/// Issuer, registry, blinding and disclosure form of a credential to mint.
pub struct AcdcMintOptions {
    /// Issuer of the credential.
    pub issuer: Identifier<'static>,
    /// Registry that records the credential's status.
    pub registry_said: Said<'static>,
    /// Nonce that blinds the whole credential (`u`).
    pub top_nonce: Option<Noncer<'static>>,
    /// Nonce that blinds the attributes (`a.u`).
    pub subject_nonce: Option<Noncer<'static>>,
    /// Which sections are written out and which are replaced by their SAID.
    pub disclosure: AcdcDisclosure,
}

impl AcdcMintOptions {
    /// Start a credential under `schema`.
    pub(crate) fn builder(&self, schema: StandardSchema) -> Result<AcdcBuilder, SchemaCodecError> {
        let schema = parse_said(schema.said_str()).ok_or(SchemaCodecError::WrongSchema)?;
        let mut builder = AcdcBuilder::with_schema_said(self.issuer.clone(), schema)
            .registry(self.registry_said.clone())
            .disclosure(self.disclosure);
        if let Some(nonce) = &self.top_nonce {
            builder = builder.nonce(nonce.clone());
        }
        if let Some(nonce) = &self.subject_nonce {
            builder = builder.subject_nonce(nonce.clone());
        }
        Ok(builder)
    }

    /// Mint a credential issued to `subject`. Without `edge` it has no edge section.
    pub(crate) fn mint_targeted(
        &self,
        schema: StandardSchema,
        subject: &Identifier<'static>,
        attributes: &str,
        edge: Option<&EdgeRule<'static>>,
    ) -> Result<SerializedAcdc, SchemaCodecError> {
        let mut builder = self
            .builder(schema)?
            .targeted_attributes(subject.clone(), Some(attributes))
            .map_err(SchemaCodecError::Codec)?;
        if let Some(edge) = edge {
            builder = builder
                .edges(None, core::slice::from_ref(edge))
                .map_err(SchemaCodecError::Codec)?;
        }
        builder.build().map_err(SchemaCodecError::Codec)
    }
}
