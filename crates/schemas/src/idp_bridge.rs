//! Attestation that an identity provider authenticated a subject.

use alloc::string::String;

use cesr::core::matter::code::DigestCode;
use keri_codec::SerializedAcdc;
use keri_events::acdc::Acdc;
use keri_events::{Identifier, Said};

use crate::attributes::{AttributeBlock, refuse_rules};
use crate::catalog::{SeloSchemaKind, StandardSchema};
use crate::edges::refuse_edges;
use crate::error::SchemaCodecError;
use crate::json_object::JsonObjectWriter;
use crate::mint::AcdcMintOptions;
use crate::timestamp::require_window;

const SCHEMA: StandardSchema = StandardSchema::Selo(SeloSchemaKind::IdpBridgeAttestation);
const MEMBERS: [&str; 8] = [
    "d",
    "u",
    "i",
    "dt",
    "issuer_origin",
    "salted_subject_hash_b3",
    "verified_at",
    "expires_at",
];

/// Links an identifier to an account at an identity provider without naming the account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeloIdpBridgeAttestationAcdc {
    /// Identifier of the authenticated subject.
    pub subject_aid: Identifier<'static>,
    /// RFC 3339 issuance time.
    pub issued_at: String,
    /// Origin of the identity provider.
    pub issuer_origin: String,
    /// Salted BLAKE3-256 digest of the provider's subject identifier.
    pub salted_subject_hash_b3: Said<'static>,
    /// RFC 3339 time at which the provider authenticated the subject.
    pub verified_at: String,
    /// RFC 3339 time at which the attestation lapses, later than `verified_at`.
    pub expires_at: String,
}

impl SeloIdpBridgeAttestationAcdc {
    /// Mint the credential.
    ///
    /// # Errors
    /// Returns [`SchemaCodecError::MalformedAttributes`] for an empty text, a time that is
    /// not RFC 3339, a `verified_at` that does not precede `expires_at` or a subject hash
    /// that is not BLAKE3-256, and
    /// [`SchemaCodecError::Codec`] if the upstream builder refuses the credential.
    pub fn build_acdc(
        &self,
        options: &AcdcMintOptions,
    ) -> Result<SerializedAcdc, SchemaCodecError> {
        require_blake3_256(&self.salted_subject_hash_b3)?;
        require_window(&self.verified_at, &self.expires_at)?;
        let attributes = JsonObjectWriter::new()
            .timestamp("dt", &self.issued_at)?
            .text("issuer_origin", &self.issuer_origin)?
            .text(
                "salted_subject_hash_b3",
                &self.salted_subject_hash_b3.to_qb64(),
            )?
            .timestamp("verified_at", &self.verified_at)?
            .timestamp("expires_at", &self.expires_at)?
            .finish();
        options.mint_targeted(SCHEMA, &self.subject_aid, &attributes, None)
    }

    /// Read the credential from `acdc`.
    ///
    /// # Errors
    /// Returns [`SchemaCodecError::WrongSchema`] for another schema,
    /// [`SchemaCodecError::MalformedAttributes`] for compacted, missing, unknown or
    /// malformed attributes, a `verified_at` that does not precede `expires_at`, a subject
    /// hash that is not BLAKE3-256, a rules section or no registry, and
    /// [`SchemaCodecError::MalformedEdges`] if there is an edge section.
    pub fn from_acdc(acdc: &Acdc<'_>) -> Result<Self, SchemaCodecError> {
        let attributes = AttributeBlock::open(acdc, SCHEMA, &MEMBERS)?;
        refuse_edges(acdc)?;
        refuse_rules(acdc)?;
        let salted_subject_hash_b3 = attributes.said("salted_subject_hash_b3")?;
        require_blake3_256(&salted_subject_hash_b3)?;
        let verified_at = attributes.timestamp("verified_at")?;
        let expires_at = attributes.timestamp("expires_at")?;
        require_window(&verified_at, &expires_at)?;
        Ok(Self {
            subject_aid: attributes.identifier("i")?,
            issued_at: attributes.timestamp("dt")?,
            issuer_origin: attributes.text("issuer_origin")?,
            salted_subject_hash_b3,
            verified_at,
            expires_at,
        })
    }
}

fn require_blake3_256(digest: &Said<'_>) -> Result<(), SchemaCodecError> {
    if digest.code() == &DigestCode::Blake3_256 {
        Ok(())
    } else {
        Err(SchemaCodecError::MalformedAttributes)
    }
}
