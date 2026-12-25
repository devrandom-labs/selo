//! The standard credential schemas and the structure every credential under one of them must
//! have, whatever validator the caller supplied.
//!
//! A schema SAID only names a document. Without a JSON Schema engine nothing else would stop
//! a credential from claiming a standard schema and carrying edges that schema forbids, such
//! as a Legal Entity vouching for its own "Qualified vLEI Issuer".

use keri::{UtcTimestamp, VerifiedGraphNode};
use keri_codec::{JsonLimits, JsonObjectView, JsonValueView};
use keri_events::{AcdcField, Said};

use crate::authorization_chain::MAX_EDGES_PER_ACDC;
use crate::caveat::{CaveatDecodeError, CaveatDenial, CaveatSet};
use crate::credential_graph::{CredentialIndex, ResolvedAuthorityOperator, attributes_view};
use crate::designated_aliases_rules::{AlteredDesignatedAliasesRules, DesignatedAliasesRules};

/// Schema SAID of the Qualified vLEI Issuer credential.
pub const GLEIF_QVI_SCHEMA_SAID: &str = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";

/// Schema SAID of the Legal Entity vLEI credential.
pub const GLEIF_LEGAL_ENTITY_SCHEMA_SAID: &str = "ENPXp1vQzRF6JwIuS-mp2U8Uf1MoADoP_GqQ62VsDZWY";

/// Schema SAID of the Official Organizational Role authorization credential.
pub const GLEIF_OOR_AUTH_SCHEMA_SAID: &str = "EKA57bKBKxr_kN7iN5i7lMUxpMG-s19dRcmov1iDxz-E";

/// Schema SAID of the Official Organizational Role credential.
pub const GLEIF_OOR_SCHEMA_SAID: &str = "EBNaNu-M9P5cgrnfl2Fvymy4E_jvxxyjb70PRtiANlJy";

/// Schema SAID of the Engagement Context Role authorization credential.
pub const GLEIF_ECR_AUTH_SCHEMA_SAID: &str = "EH6ekLjSr8V32WyFbGe1zXjTzFs9PkTYmupJ9H65O14g";

/// Schema SAID of the Engagement Context Role credential.
pub const GLEIF_ECR_SCHEMA_SAID: &str = "EEy9PkikFcANV1l7EHukCeXqrzT1hNZjGlUk7wuMO5jw";

/// Schema SAID of the verifiable iXBRL report attestation.
pub const GLEIF_IXBRL_ATTESTATION_SCHEMA_SAID: &str =
    "EMhvwOlyEJ9kN4PrwCpr9Jsv7TxPhiYveZ0oP3lJzdEi";

/// Schema SAID of the public designated-aliases attestation.
pub const DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID: &str =
    "EN6Oh5XSD5_q2Hgu-aqpdfbVepdpYpFlgz6zvJL5b_r5";

/// Schema SAID of the private designated-aliases attestation.
pub const DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID: &str =
    "EDthuv3Zf67Y_Ly_wpVm8TUKaoVKxXUKCyAI9VeofR7X";

/// Schema SAID of the Selo organization credential.
pub const SELO_ORGANIZATION_SCHEMA_SAID: &str = "EG1pNEy1o_dK7AC8jToeXrCOoJlgR8W9YlXEmEuwHs8b";

/// Schema SAID of the Selo organization role credential.
pub const SELO_ORG_ROLE_SCHEMA_SAID: &str = "EBku9ZoG9th8Sby4RDeNNGvHwMrISsNSd6QWs4uEoyDB";

/// Schema SAID of the Selo capability grant credential.
pub const SELO_CAPABILITY_GRANT_SCHEMA_SAID: &str = "EGSxJP2ePCZZX-JGi7wpW1nP0C3rrWR-CVvUfR3_QaG2";

/// Schema SAID of the Selo OAuth client registration credential.
pub const SELO_OAUTH_CLIENT_SCHEMA_SAID: &str = "EIO0tt9VOT318vYWaDcDvrAy9zm6QENXsD8v5unj0B25";

/// Schema SAID of the Selo identity provider bridge attestation.
pub const SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID: &str =
    "EBGXW7Fx9UCZBfIU_JEIQjFJlWEFMIukg-2NPV1jW11y";

/// Schema SAIDs of the standard credentials that lend authority to a credential resting on
/// them.
///
/// The other seven standard schemas attest a fact or authorize one named issuance. Holding a
/// credential under one of those is no ground for granting anything.
pub const AUTHORITY_SCHEMA_SAIDS: [&str; 7] = [
    SELO_CAPABILITY_GRANT_SCHEMA_SAID,
    SELO_ORG_ROLE_SCHEMA_SAID,
    SELO_ORGANIZATION_SCHEMA_SAID,
    GLEIF_QVI_SCHEMA_SAID,
    GLEIF_LEGAL_ENTITY_SCHEMA_SAID,
    GLEIF_OOR_SCHEMA_SAID,
    GLEIF_ECR_SCHEMA_SAID,
];

const NANOS_PER_SECOND: i128 = 1_000_000_000;

/// JSON type of a required attribute.
enum AttributeShape {
    Text,
    List,
}

/// One attribute a schema requires in `a`.
struct RequiredAttribute {
    name: &'static str,
    shape: AttributeShape,
}

impl RequiredAttribute {
    /// The attribute, if `attributes` holds it with the required JSON type.
    fn find_in<'v>(&self, attributes: &'v JsonObjectView) -> Option<&'v JsonValueView> {
        attributes.get(self.name).filter(|value| match self.shape {
            AttributeShape::Text => value.as_str().is_some(),
            AttributeShape::List => value.as_array().is_some(),
        })
    }
}

const fn text(name: &'static str) -> RequiredAttribute {
    RequiredAttribute {
        name,
        shape: AttributeShape::Text,
    }
}

const fn list(name: &'static str) -> RequiredAttribute {
    RequiredAttribute {
        name,
        shape: AttributeShape::List,
    }
}

/// One edge a schema accepts: its label, the schema of its target and its operators.
struct AcceptedEdge {
    label: &'static str,
    target_schema: &'static str,
    operators: &'static [ResolvedAuthorityOperator],
}

const fn issued_to_issuer(label: &'static str, target_schema: &'static str) -> AcceptedEdge {
    AcceptedEdge {
        label,
        target_schema,
        operators: &[ResolvedAuthorityOperator::I2I],
    }
}

/// What a schema says about the `e` section.
enum EdgeRequirement {
    /// `e` must be absent: the credential is a root of authority or a self-attestation.
    Forbidden,
    /// `e` holds exactly one edge, one of these.
    ExactlyOne(&'static [AcceptedEdge]),
    /// `e` may hold up to [`MAX_EDGES_PER_ACDC`] edges under any labels, each drawing
    /// authority (`I2I` or `DI2I`) from a credential that lends it.
    ///
    /// The published capability grant schema also permits `NI2I` on an edge. Selo is stricter:
    /// a grant passes on authority and cites nothing else.
    AuthorityOnly,
}

/// What a schema demands beyond its edges and required attributes.
enum FurtherRequirement {
    Nothing,
    /// The attributes hold a caveat that decodes.
    Caveats,
    /// `verified_at` precedes `expires_at`.
    ValidityWindow,
    /// The issuer attests its own aliases: there is no issuee, and the rules are these.
    SelfAttestation {
        rules: DesignatedAliasesRules,
        nonce: TopNonceRule,
    },
}

/// Whether a credential may carry a top-level nonce (`u`).
enum TopNonceRule {
    Forbidden,
    Optional,
}

/// Structure every credential under `schema` has.
struct SchemaStructure {
    schema: &'static str,
    attributes: &'static [RequiredAttribute],
    edges: EdgeRequirement,
    further: FurtherRequirement,
}

const fn plain(
    schema: &'static str,
    attributes: &'static [RequiredAttribute],
    edges: EdgeRequirement,
) -> SchemaStructure {
    SchemaStructure {
        schema,
        attributes,
        edges,
        further: FurtherRequirement::Nothing,
    }
}

const DESIGNATED_ALIASES_ATTRIBUTES: &[RequiredAttribute] = &[text("dt"), list("ids")];

const fn designated_aliases(
    schema: &'static str,
    rules: DesignatedAliasesRules,
    nonce: TopNonceRule,
) -> SchemaStructure {
    SchemaStructure {
        schema,
        attributes: DESIGNATED_ALIASES_ATTRIBUTES,
        edges: EdgeRequirement::Forbidden,
        further: FurtherRequirement::SelfAttestation { rules, nonce },
    }
}

/// Structure of the 14 standard schemas, from the `required` members of their JSON Schema
/// documents.
static KNOWN_SCHEMA_STRUCTURES: [SchemaStructure; 14] = [
    plain(
        GLEIF_QVI_SCHEMA_SAID,
        &[text("i"), text("dt"), text("LEI")],
        EdgeRequirement::Forbidden,
    ),
    plain(
        GLEIF_LEGAL_ENTITY_SCHEMA_SAID,
        &[text("i"), text("dt"), text("LEI")],
        EdgeRequirement::ExactlyOne(&[issued_to_issuer("qvi", GLEIF_QVI_SCHEMA_SAID)]),
    ),
    plain(
        GLEIF_OOR_AUTH_SCHEMA_SAID,
        &[
            text("i"),
            text("dt"),
            text("AID"),
            text("LEI"),
            text("personLegalName"),
            text("officialRole"),
        ],
        EdgeRequirement::ExactlyOne(&[issued_to_issuer("le", GLEIF_LEGAL_ENTITY_SCHEMA_SAID)]),
    ),
    plain(
        GLEIF_OOR_SCHEMA_SAID,
        &[
            text("i"),
            text("dt"),
            text("LEI"),
            text("personLegalName"),
            text("officialRole"),
        ],
        EdgeRequirement::ExactlyOne(&[issued_to_issuer("auth", GLEIF_OOR_AUTH_SCHEMA_SAID)]),
    ),
    plain(
        GLEIF_ECR_AUTH_SCHEMA_SAID,
        &[
            text("i"),
            text("dt"),
            text("AID"),
            text("LEI"),
            text("personLegalName"),
            text("engagementContextRole"),
        ],
        EdgeRequirement::ExactlyOne(&[issued_to_issuer("le", GLEIF_LEGAL_ENTITY_SCHEMA_SAID)]),
    ),
    plain(
        GLEIF_ECR_SCHEMA_SAID,
        &[
            text("i"),
            text("dt"),
            text("LEI"),
            text("personLegalName"),
            text("engagementContextRole"),
        ],
        EdgeRequirement::ExactlyOne(&[
            issued_to_issuer("auth", GLEIF_ECR_AUTH_SCHEMA_SAID),
            issued_to_issuer("le", GLEIF_LEGAL_ENTITY_SCHEMA_SAID),
        ]),
    ),
    plain(
        GLEIF_IXBRL_ATTESTATION_SCHEMA_SAID,
        &[text("dt"), text("rd"), list("f")],
        EdgeRequirement::ExactlyOne(&[
            issued_to_issuer("oor", GLEIF_OOR_SCHEMA_SAID),
            issued_to_issuer("ecr", GLEIF_ECR_SCHEMA_SAID),
        ]),
    ),
    designated_aliases(
        DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID,
        DesignatedAliasesRules::PUBLIC,
        TopNonceRule::Forbidden,
    ),
    // The published schema describes a top-level nonce and does not require it.
    designated_aliases(
        DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID,
        DesignatedAliasesRules::PRIVATE,
        TopNonceRule::Optional,
    ),
    plain(
        SELO_ORGANIZATION_SCHEMA_SAID,
        &[
            text("i"),
            text("dt"),
            text("org_slug"),
            text("display_name"),
            text("primary_domain"),
        ],
        EdgeRequirement::Forbidden,
    ),
    plain(
        SELO_ORG_ROLE_SCHEMA_SAID,
        &[
            text("i"),
            text("dt"),
            text("org_aid"),
            text("role_kind"),
            list("role_slugs"),
        ],
        EdgeRequirement::ExactlyOne(&[AcceptedEdge {
            label: "org",
            target_schema: SELO_ORGANIZATION_SCHEMA_SAID,
            operators: &[
                ResolvedAuthorityOperator::I2I,
                ResolvedAuthorityOperator::Di2I,
            ],
        }]),
    ),
    SchemaStructure {
        schema: SELO_CAPABILITY_GRANT_SCHEMA_SAID,
        attributes: &[text("i"), text("dt")],
        edges: EdgeRequirement::AuthorityOnly,
        further: FurtherRequirement::Caveats,
    },
    plain(
        SELO_OAUTH_CLIENT_SCHEMA_SAID,
        &[
            text("i"),
            text("dt"),
            text("client_id"),
            list("redirect_uris"),
            text("token_binding"),
            list("grant_types"),
        ],
        EdgeRequirement::Forbidden,
    ),
    SchemaStructure {
        schema: SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID,
        attributes: &[
            text("i"),
            text("dt"),
            text("issuer_origin"),
            text("salted_subject_hash_b3"),
            text("verified_at"),
            text("expires_at"),
        ],
        edges: EdgeRequirement::Forbidden,
        further: FurtherRequirement::ValidityWindow,
    },
];

/// How a credential breaks the structure of its standard schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StructureViolation {
    /// An edge, attribute, nonce or rule is missing, misplaced or not what the schema wants.
    Shape,
    /// The caveat is present and does not decode.
    Caveats(CaveatDecodeError),
}

fn structure_of(schema: &str) -> Option<&'static SchemaStructure> {
    KNOWN_SCHEMA_STRUCTURES
        .iter()
        .find(|structure| structure.schema == schema)
}

/// `schema` itself, if it is one of the 14 standard ones.
pub(crate) fn standard_schema(schema: &Said<'static>) -> Option<Said<'static>> {
    structure_of(&schema.to_qb64()).map(|_structure| schema.clone())
}

/// Refuse the first credential of the graph that breaks the structure of its standard schema.
/// A credential under any other schema is not judged here.
pub(crate) fn check_known_structures(
    index: &CredentialIndex<'_>,
    limits: JsonLimits,
) -> Result<(), StructureViolation> {
    index.nodes().iter().try_for_each(|node| {
        structure_of(&node.schema_said().to_qb64()).map_or(Ok(()), |structure| {
            check_edges(&structure.edges, node, index)?;
            check_attributes(structure, node, limits)
        })
    })
}

fn check_attributes(
    structure: &SchemaStructure,
    node: &VerifiedGraphNode,
    limits: JsonLimits,
) -> Result<(), StructureViolation> {
    let attributes = attributes_view(node.credential(), limits).ok_or(StructureViolation::Shape)?;
    let complete = structure
        .attributes
        .iter()
        .all(|required| required.find_in(&attributes).is_some());
    if !complete {
        return Err(StructureViolation::Shape);
    }
    match &structure.further {
        FurtherRequirement::Nothing => Ok(()),
        FurtherRequirement::Caveats => CaveatSet::from_attributes_view(&attributes)
            .map_err(StructureViolation::Caveats)?
            .map(|_caveats| ())
            .ok_or(StructureViolation::Shape),
        FurtherRequirement::ValidityWindow => lapse_of(&attributes)
            .map(|_lapse| ())
            .ok_or(StructureViolation::Shape),
        FurtherRequirement::SelfAttestation { rules, nonce } => {
            check_self_attestation(node, &attributes, nonce)?;
            check_rules(node, *rules, limits)
        }
    }
}

/// Refuse an issuee, and a top-level nonce where the schema has none.
fn check_self_attestation(
    node: &VerifiedGraphNode,
    attributes: &JsonObjectView,
    nonce: &TopNonceRule,
) -> Result<(), StructureViolation> {
    let nonce_refused =
        matches!(nonce, TopNonceRule::Forbidden) && node.credential().nonce().is_some();
    if nonce_refused || attributes.get("i").is_some() {
        return Err(StructureViolation::Shape);
    }
    Ok(())
}

/// Require the rules section to be there and, if it is disclosed, to be `rules`. The SAID of a
/// compacted one already binds the issuer to its text.
fn check_rules(
    node: &VerifiedGraphNode,
    rules: DesignatedAliasesRules,
    limits: JsonLimits,
) -> Result<(), StructureViolation> {
    let block = match node.credential().rules() {
        None => return Err(StructureViolation::Shape),
        Some(AcdcField::Said(_)) => return Ok(()),
        Some(AcdcField::Block(block)) => block,
    };
    let section = JsonObjectView::parse(block.payload().as_bytes(), limits)
        .ok()
        .ok_or(StructureViolation::Shape)?;
    rules
        .check(&section)
        .map_err(|AlteredDesignatedAliasesRules| StructureViolation::Shape)
}

/// When an identity provider attestation lapses, or `None` if `verified_at` does not precede
/// `expires_at` or either is not a datetime.
fn lapse_of(attributes: &JsonObjectView) -> Option<UtcTimestamp> {
    let instant = |name| {
        attributes
            .get_str(name)
            .and_then(|text| UtcTimestamp::parse(text).ok())
    };
    instant("verified_at")
        .zip(instant("expires_at"))
        .filter(|(verified_at, expires_at)| verified_at < expires_at)
        .map(|(_verified_at, expires_at)| expires_at)
}

/// Refuse the first identity provider attestation of the graph that has lapsed at
/// `eval_unix_s`.
///
/// A fraction of a second in `expires_at` is dropped: a clock that reads whole seconds cannot
/// tell whether that fraction has passed. An attestation without a readable window counts as
/// lapsed, though [`check_known_structures`] refuses it first.
pub(crate) fn check_attestations_current(
    index: &CredentialIndex<'_>,
    limits: JsonLimits,
    eval_unix_s: u64,
) -> Result<(), CaveatDenial> {
    index
        .nodes()
        .iter()
        .filter(|node| node.schema_said().to_qb64() == SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID)
        .try_for_each(|node| {
            attributes_view(node.credential(), limits)
                .and_then(|attributes| lapse_of(&attributes))
                .and_then(|lapse| lapse.unix_nanos().checked_div_euclid(NANOS_PER_SECOND))
                .filter(|expires_at_unix_s| i128::from(eval_unix_s) < *expires_at_unix_s)
                .map(|_current| ())
                .ok_or(CaveatDenial::Expired)
        })
}

/// Refuse a credential no other may draw authority from: one under a standard schema that is
/// not among [`AUTHORITY_SCHEMA_SAIDS`]. What a custom schema means is for its validator.
pub(crate) fn check_lends_authority(node: &VerifiedGraphNode) -> Result<(), StructureViolation> {
    let schema = node.schema_said().to_qb64();
    if structure_of(&schema).is_some() && !AUTHORITY_SCHEMA_SAIDS.contains(&schema.as_str()) {
        return Err(StructureViolation::Shape);
    }
    Ok(())
}

/// Require every edge of `node` to draw authority from a credential under one of
/// [`AUTHORITY_SCHEMA_SAIDS`].
///
/// Stricter than [`check_lends_authority`]: a custom schema is refused too, since no validator
/// a caller supplies can add to the parents a standard schema accepts.
fn check_authority_edges(
    node: &VerifiedGraphNode,
    index: &CredentialIndex<'_>,
) -> Result<(), StructureViolation> {
    if node.edges().len() > MAX_EDGES_PER_ACDC {
        return Err(StructureViolation::Shape);
    }
    node.edges().iter().try_for_each(|edge| {
        let target = index
            .node(edge.target_said())
            .ok_or(StructureViolation::Shape)?;
        match ResolvedAuthorityOperator::of(edge, target) {
            ResolvedAuthorityOperator::I2I | ResolvedAuthorityOperator::Di2I
                if AUTHORITY_SCHEMA_SAIDS.contains(&target.schema_said().to_qb64().as_str()) =>
            {
                Ok(())
            }
            ResolvedAuthorityOperator::I2I
            | ResolvedAuthorityOperator::Di2I
            | ResolvedAuthorityOperator::NonAuthorityNi2I => Err(StructureViolation::Shape),
        }
    })
}

fn check_edges(
    requirement: &EdgeRequirement,
    node: &VerifiedGraphNode,
    index: &CredentialIndex<'_>,
) -> Result<(), StructureViolation> {
    let accepted = match requirement {
        EdgeRequirement::AuthorityOnly => return check_authority_edges(node, index),
        EdgeRequirement::Forbidden if node.credential().edges().is_none() => return Ok(()),
        EdgeRequirement::Forbidden => return Err(StructureViolation::Shape),
        EdgeRequirement::ExactlyOne(accepted) => *accepted,
    };
    let [edge] = node.edges() else {
        return Err(StructureViolation::Shape);
    };
    let target = index
        .node(edge.target_said())
        .ok_or(StructureViolation::Shape)?;
    let target_schema = target.schema_said().to_qb64();
    let operator = ResolvedAuthorityOperator::of(edge, target);
    accepted
        .iter()
        .find(|candidate| {
            candidate.label == edge.label()
                && candidate.target_schema == target_schema
                && candidate.operators.contains(&operator)
        })
        .map(|_accepted| ())
        .ok_or(StructureViolation::Shape)
}
