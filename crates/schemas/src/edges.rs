//! Strict reading of an edge section (`e`).

use keri_codec::{EdgeOperator, EdgeRule, JsonObjectView};
use keri_events::acdc::{Acdc, AcdcField, SadBlock};
use selo_verify::AUTHORITY_SCHEMA_SAIDS;

use crate::attributes::section_view;
use crate::error::SchemaCodecError;
use crate::qualified_text::parse_said;

/// Refuse a credential that holds an edge section, disclosed or compacted.
pub(crate) fn refuse_edges(acdc: &Acdc<'_>) -> Result<(), SchemaCodecError> {
    if acdc.edges().is_some() {
        return Err(SchemaCodecError::MalformedEdges);
    }
    Ok(())
}

/// Refuse `NI2I`, which draws no authority from the edge's target.
pub(crate) fn require_authority(operator: Option<EdgeOperator>) -> Result<(), SchemaCodecError> {
    match operator {
        Some(EdgeOperator::Ni2I) => Err(SchemaCodecError::MalformedEdges),
        Some(EdgeOperator::I2I | EdgeOperator::Di2I) | None => Ok(()),
    }
}

/// Refuse an edge that does not name the schema of a credential that lends authority.
pub(crate) fn require_authority_schema(edge: &EdgeRule<'_>) -> Result<(), SchemaCodecError> {
    edge.schema()
        .map(|schema| schema.to_qb64())
        .filter(|schema| AUTHORITY_SCHEMA_SAIDS.contains(&schema.as_str()))
        .map(|_| ())
        .ok_or(SchemaCodecError::MalformedEdges)
}

/// The only edge of `section`, which must be labelled `label`.
///
/// The operator returned is the one in force: the edge's own, or else the section's.
pub(crate) fn sole_edge(
    section: &AcdcField<'_, SadBlock<'_>>,
    label: &'static str,
) -> Result<EdgeRule<'static>, SchemaCodecError> {
    let AcdcField::Block(block) = section else {
        return Err(SchemaCodecError::MalformedEdges);
    };
    let section = section_view(block)?;
    refuse_unknown_members(&section, &["d", "o", label])?;
    let edge = section
        .get_object(label)
        .ok_or(SchemaCodecError::MalformedEdges)?;
    refuse_unknown_members(edge, &["n", "s", "o"])?;

    let node = edge
        .get_str("n")
        .and_then(parse_said)
        .ok_or(SchemaCodecError::MalformedEdges)?;
    let mut rule = EdgeRule::new(label, node);
    if let Some(schema) = edge.get("s") {
        let schema = schema
            .as_str()
            .and_then(parse_said)
            .ok_or(SchemaCodecError::MalformedEdges)?;
        rule = rule.with_schema(schema);
    }
    let shared_operator = operator_member(&section)?;
    if let Some(operator) = operator_member(edge)?.or(shared_operator) {
        rule = rule.with_operator(operator);
    }
    Ok(rule)
}

fn refuse_unknown_members(view: &JsonObjectView, known: &[&str]) -> Result<(), SchemaCodecError> {
    if view.iter().any(|(member, _)| !known.contains(&member)) {
        return Err(SchemaCodecError::MalformedEdges);
    }
    Ok(())
}

fn operator_member(view: &JsonObjectView) -> Result<Option<EdgeOperator>, SchemaCodecError> {
    let operator = view
        .get("o")
        .map(|value| {
            value
                .as_str()
                .and_then(EdgeOperator::from_wire)
                .ok_or(SchemaCodecError::MalformedEdges)
        })
        .transpose()?;
    require_authority(operator)?;
    Ok(operator)
}
