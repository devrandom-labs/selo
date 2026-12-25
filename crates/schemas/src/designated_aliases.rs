//! Attestation of the aliases an identifier's controller designates, such as `did:webs` DIDs.

use alloc::string::String;
use alloc::vec::Vec;

use cesr::core::matter::code::NoncerCode;
use cesr::core::primitives::Noncer;
use keri_codec::{AcdcDisclosure, SerializedAcdc};
use keri_events::Identifier;
use keri_events::acdc::{Acdc, AcdcField};
use selo_verify::{AlteredDesignatedAliasesRules, DesignatedAliasesRules};

use crate::attributes::{AttributeBlock, section_view};
use crate::catalog::{GleifSchemaKind, SchemaCatalog, StandardSchema};
use crate::edges::refuse_edges;
use crate::error::SchemaCodecError;
use crate::json_object::JsonObjectWriter;
use crate::mint::AcdcMintOptions;

const PUBLIC_MEMBERS: [&str; 3] = ["d", "dt", "ids"];
const PRIVATE_MEMBERS: [&str; 4] = ["d", "u", "dt", "ids"];

/// Whether an attestation of aliases may be published.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DesignatedAliasesVisibility {
    /// Anyone may see the attestation; it carries no nonce.
    Public,
    /// Nonces blind the attestation, so its SAIDs do not reveal the aliases.
    Private,
}

impl DesignatedAliasesVisibility {
    const fn schema(self) -> StandardSchema {
        StandardSchema::Gleif(match self {
            Self::Public => GleifSchemaKind::DesignatedAliasesPublic,
            Self::Private => GleifSchemaKind::DesignatedAliasesPrivate,
        })
    }

    const fn members(self) -> &'static [&'static str] {
        match self {
            Self::Public => &PUBLIC_MEMBERS,
            Self::Private => &PRIVATE_MEMBERS,
        }
    }

    const fn rules(self) -> DesignatedAliasesRules {
        match self {
            Self::Public => DesignatedAliasesRules::PUBLIC,
            Self::Private => DesignatedAliasesRules::PRIVATE,
        }
    }

    fn of(acdc: &Acdc<'_>) -> Result<Self, SchemaCodecError> {
        let AcdcField::Said(said) = acdc.schema() else {
            return Err(SchemaCodecError::WrongSchema);
        };
        match SchemaCatalog::by_said(&said.to_qb64()) {
            Some(StandardSchema::Gleif(GleifSchemaKind::DesignatedAliasesPublic)) => {
                Ok(Self::Public)
            }
            Some(StandardSchema::Gleif(GleifSchemaKind::DesignatedAliasesPrivate)) => {
                Ok(Self::Private)
            }
            Some(_) | None => Err(SchemaCodecError::WrongSchema),
        }
    }

    fn rules_json(self) -> Result<String, SchemaCodecError> {
        self.rules()
            .clauses()
            .iter()
            .try_fold(JsonObjectWriter::new(), |rules, clause| {
                let clause_json = JsonObjectWriter::new().text("l", clause.text)?.finish();
                Ok(rules.json(clause.name, &clause_json))
            })
            .map(JsonObjectWriter::finish)
    }

    /// Require the disclosed rules this visibility prescribes.
    fn check_rules(self, acdc: &Acdc<'_>) -> Result<(), SchemaCodecError> {
        let Some(AcdcField::Block(block)) = acdc.rules() else {
            return Err(SchemaCodecError::MalformedAttributes);
        };
        self.rules()
            .check(&section_view(block)?)
            .map_err(|AlteredDesignatedAliasesRules| SchemaCodecError::MalformedAttributes)
    }

    /// The metadata form writes an empty top-level nonce of its own: a public attestation may
    /// not have one, and a private one then needs no other.
    fn check_mint_nonces(self, options: &AcdcMintOptions) -> Result<(), SchemaCodecError> {
        let top = options.top_nonce.as_ref();
        let subject = options.subject_nonce.as_ref();
        match (self, options.disclosure) {
            (Self::Public, AcdcDisclosure::Metadata) => Err(SchemaCodecError::MalformedAttributes),
            (Self::Public, _) => refuse_nonce(top).and_then(|()| refuse_nonce(subject)),
            (Self::Private, AcdcDisclosure::Metadata) => require_salt(subject),
            (Self::Private, _) => require_salt(top).and_then(|()| require_salt(subject)),
        }
    }
}

/// Lists the only aliases the issuer accepts for its identifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeloDesignatedAliasesAcdc {
    /// Whether the attestation is public or blinded.
    pub visibility: DesignatedAliasesVisibility,
    /// Always `None`: both schemas describe an attestation by the issuer about itself and
    /// forbid an issuee.
    pub subject_aid: Option<Identifier<'static>>,
    /// RFC 3339 designation time.
    pub issued_at: String,
    /// Designated aliases; at least one.
    pub ids: Vec<String>,
}

impl SeloDesignatedAliasesAcdc {
    /// Mint the attestation, with the rules its schema prescribes.
    ///
    /// # Errors
    /// Returns [`SchemaCodecError::MalformedAttributes`] for a subject, an empty text or list,
    /// a time that is not RFC 3339, a public attestation with a nonce or in the metadata form,
    /// or a private one without a salt for both nonces, and [`SchemaCodecError::Codec`] if the
    /// upstream builder refuses the credential.
    pub fn build_acdc(
        &self,
        options: &AcdcMintOptions,
    ) -> Result<SerializedAcdc, SchemaCodecError> {
        if self.subject_aid.is_some() {
            return Err(SchemaCodecError::MalformedAttributes);
        }
        self.visibility.check_mint_nonces(options)?;
        let attributes = JsonObjectWriter::new()
            .timestamp("dt", &self.issued_at)?
            .texts("ids", &self.ids)?
            .finish();
        options
            .builder(self.visibility.schema())?
            .untargeted_attributes(&attributes)
            .map_err(SchemaCodecError::Codec)?
            .rules_json(&self.visibility.rules_json()?)
            .map_err(SchemaCodecError::Codec)?
            .build()
            .map_err(SchemaCodecError::Codec)
    }

    /// Read the attestation from `acdc`.
    ///
    /// # Errors
    /// Returns [`SchemaCodecError::WrongSchema`] for another schema,
    /// [`SchemaCodecError::MalformedAttributes`] for compacted, missing, unknown or
    /// malformed attributes, no registry, rules that are compacted or not the ones the schema
    /// prescribes, a public attestation with a nonce or a private one without a salt for both
    /// nonces, and [`SchemaCodecError::MalformedEdges`] if there is an edge section.
    pub fn from_acdc(acdc: &Acdc<'_>) -> Result<Self, SchemaCodecError> {
        let visibility = DesignatedAliasesVisibility::of(acdc)?;
        let attributes = AttributeBlock::open(acdc, visibility.schema(), visibility.members())?;
        refuse_edges(acdc)?;
        visibility.check_rules(acdc)?;
        match visibility {
            DesignatedAliasesVisibility::Public => refuse_nonce(acdc.nonce())?,
            DesignatedAliasesVisibility::Private => {
                require_salt(acdc.nonce())?;
                attributes.salt("u")?;
            }
        }
        Ok(Self {
            visibility,
            subject_aid: None,
            issued_at: attributes.timestamp("dt")?,
            ids: attributes.texts("ids")?,
        })
    }
}

const fn refuse_nonce(nonce: Option<&Noncer<'_>>) -> Result<(), SchemaCodecError> {
    match nonce {
        Some(_) => Err(SchemaCodecError::MalformedAttributes),
        None => Ok(()),
    }
}

fn require_salt(nonce: Option<&Noncer<'_>>) -> Result<(), SchemaCodecError> {
    nonce
        .filter(|nonce| nonce.code() != &NoncerCode::Empty)
        .map(|_| ())
        .ok_or(SchemaCodecError::MalformedAttributes)
}
