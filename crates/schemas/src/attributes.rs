//! Strict reading of a disclosed attribute block (`a`).

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;

use cesr::core::matter::code::NoncerCode;
use cesr::core::primitives::Noncer;
use keri_codec::{JsonObjectView, JsonValueView};
use keri_events::acdc::{Acdc, AcdcField, SadBlock};
use keri_events::{Identifier, Said};
use selo_verify::DEFAULT_CESR_FRAME_LIMITS;

use crate::catalog::StandardSchema;
use crate::error::SchemaCodecError;
use crate::qualified_text::{parse_identifier, parse_noncer, parse_said};
use crate::timestamp::require_timestamp;

/// Refuse a credential that does not name `schema` by SAID.
pub(crate) fn require_schema(
    acdc: &Acdc<'_>,
    schema: StandardSchema,
) -> Result<(), SchemaCodecError> {
    match acdc.schema() {
        AcdcField::Said(said) if said.to_qb64() == schema.said_str() => Ok(()),
        AcdcField::Said(_) | AcdcField::Block(_) => Err(SchemaCodecError::WrongSchema),
    }
}

/// Refuse a credential that holds a rules section, which no Selo-native schema has.
pub(crate) fn refuse_rules(acdc: &Acdc<'_>) -> Result<(), SchemaCodecError> {
    if acdc.rules().is_some() {
        return Err(SchemaCodecError::MalformedAttributes);
    }
    Ok(())
}

/// Parse the payload of a section block.
pub(crate) fn section_view(block: &SadBlock<'_>) -> Result<JsonObjectView, SchemaCodecError> {
    JsonObjectView::parse(block.payload().as_bytes(), DEFAULT_CESR_FRAME_LIMITS.json)
        .map_err(SchemaCodecError::Codec)
}

/// The disclosed attributes of one credential.
pub(crate) struct AttributeBlock {
    view: JsonObjectView,
}

impl AttributeBlock {
    /// Open the attributes of a credential under `schema`, which may hold only `members`. The
    /// credential must name a registry, without which it could not be revoked.
    pub(crate) fn open(
        acdc: &Acdc<'_>,
        schema: StandardSchema,
        members: &[&str],
    ) -> Result<Self, SchemaCodecError> {
        require_schema(acdc, schema)?;
        if acdc.registry().is_none() {
            return Err(SchemaCodecError::MalformedAttributes);
        }
        let Some(AcdcField::Block(block)) = acdc.attributes() else {
            return Err(SchemaCodecError::MalformedAttributes);
        };
        let view = section_view(block)?;
        if view.iter().any(|(member, _)| !members.contains(&member)) {
            return Err(SchemaCodecError::MalformedAttributes);
        }
        let attributes = Self { view };
        attributes.said("d")?;
        if attributes
            .view
            .get("u")
            .is_some_and(|nonce| nonce.as_str().is_none())
        {
            return Err(SchemaCodecError::MalformedAttributes);
        }
        Ok(attributes)
    }

    pub(crate) const fn view(&self) -> &JsonObjectView {
        &self.view
    }

    fn str(&self, key: &str) -> Result<&str, SchemaCodecError> {
        self.view
            .get(key)
            .and_then(non_empty_str)
            .ok_or(SchemaCodecError::MalformedAttributes)
    }

    /// The non-empty text under `key`.
    pub(crate) fn text(&self, key: &str) -> Result<String, SchemaCodecError> {
        self.str(key).map(ToOwned::to_owned)
    }

    /// The RFC 3339 date and time under `key`, as written.
    pub(crate) fn timestamp(&self, key: &str) -> Result<String, SchemaCodecError> {
        self.str(key)
            .and_then(require_timestamp)
            .map(ToOwned::to_owned)
    }

    /// The non-empty text under `key`, or `None` if the member is absent.
    pub(crate) fn optional_text(&self, key: &str) -> Result<Option<String>, SchemaCodecError> {
        self.view.get(key).map(|_| self.text(key)).transpose()
    }

    /// The non-empty list of non-empty texts under `key`.
    pub(crate) fn texts(&self, key: &str) -> Result<Vec<String>, SchemaCodecError> {
        self.view
            .get_array(key)
            .filter(|items| !items.is_empty())
            .and_then(|items| {
                items
                    .iter()
                    .map(|item| non_empty_str(item).map(ToOwned::to_owned))
                    .collect()
            })
            .ok_or(SchemaCodecError::MalformedAttributes)
    }

    /// The identifier under `key`.
    pub(crate) fn identifier(&self, key: &str) -> Result<Identifier<'static>, SchemaCodecError> {
        parse_identifier(self.str(key)?).ok_or(SchemaCodecError::MalformedAttributes)
    }

    /// The nonce under `key`, which must not be the empty one.
    pub(crate) fn salt(&self, key: &str) -> Result<Noncer<'static>, SchemaCodecError> {
        parse_noncer(self.str(key)?)
            .filter(|nonce| nonce.code() != &NoncerCode::Empty)
            .ok_or(SchemaCodecError::MalformedAttributes)
    }

    /// The digest under `key`.
    pub(crate) fn said(&self, key: &str) -> Result<Said<'static>, SchemaCodecError> {
        parse_said(self.str(key)?).ok_or(SchemaCodecError::MalformedAttributes)
    }
}

fn non_empty_str(value: &JsonValueView) -> Option<&str> {
    value.as_str().filter(|text| !text.is_empty())
}
