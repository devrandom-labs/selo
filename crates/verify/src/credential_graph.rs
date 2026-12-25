//! A presented credential and its chain, joined to key and registry evidence and verified as
//! one graph.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use keri::{
    ChainCredential, CredentialError, CredentialEvidence, CredentialProfile,
    CredentialVerificationError, CredentialVerificationLimits, CredentialVerifier, Di2iSupport,
    IssueePresence, KeyState, RegistryRequirement, VerifiedCredentialGraph, VerifiedGraphEdge,
    VerifiedGraphNode,
};
use keri_codec::{
    CredentialSchema, Deserialize, EdgeOperator, JsonLimits, JsonObjectView, SaidPinnedSchema,
    SchemaError,
};
use keri_events::{Acdc, AcdcField, BlidAttributeBlock, Said};

use crate::authorization_chain::CustomSchemaPolicy;
use crate::event_coordinate::{EventCoordinate, cmp_said};
use crate::kel::VerifiedKel;
use crate::kel_bundle::KelBundle;
use crate::known_schemas::standard_schema;
use crate::stream_bounds::check_body_size;
use crate::tel_ledger::{CredentialStanding, StandingHorizon, TelLedger};
use crate::{MAX_WIRE_FRAME_BYTES, VerificationPolicy};

/// Most distinct credentials in one graph, the bound of the upstream verifier.
const MAX_GRAPH_NODES: usize = 1024;

/// Longest chain of edges in one graph, the bound of the upstream verifier.
const MAX_GRAPH_DEPTH: usize = 64;

/// What an edge says about authority once an omitted operator is resolved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ResolvedAuthorityOperator {
    /// The target was issued to the issuer of the credential holding the edge.
    I2I,
    /// The target was issued to that issuer or to a delegator of it.
    Di2I,
    /// The edge refers to its target without drawing authority from it.
    NonAuthorityNi2I,
}

impl ResolvedAuthorityOperator {
    /// Resolve `edge` against its verified `target`.
    ///
    /// ACDC reads an omitted operator as `I2I` when the target has an issuee and as `NI2I`
    /// when it has none. An untargeted credential therefore never confers authority.
    pub(crate) const fn of(edge: &VerifiedGraphEdge, target: &VerifiedGraphNode) -> Self {
        match (edge.effective_operator(), target.issuee()) {
            (Some(EdgeOperator::I2I), _) | (None, IssueePresence::Targeted(_)) => Self::I2I,
            (Some(EdgeOperator::Di2I), _) => Self::Di2I,
            (Some(EdgeOperator::Ni2I), _)
            | (None, IssueePresence::Untargeted | IssueePresence::Undisclosed) => {
                Self::NonAuthorityNi2I
            }
        }
    }
}

/// The nodes of a verified graph, addressable by SAID.
pub(crate) struct CredentialIndex<'g> {
    nodes: &'g [VerifiedGraphNode],
    /// Positions in `nodes`, sorted by the SAID of the node.
    by_said: Vec<usize>,
}

impl<'g> CredentialIndex<'g> {
    pub(crate) fn new(graph: &'g VerifiedCredentialGraph) -> Self {
        let nodes = graph.nodes();
        let mut by_said: Vec<usize> = (0..nodes.len()).collect();
        by_said.sort_by(|left, right| cmp_said(nodes[*left].said(), nodes[*right].said()));
        Self { nodes, by_said }
    }

    /// Every node, targets before the credentials that point at them; the root is last.
    pub(crate) const fn nodes(&self) -> &'g [VerifiedGraphNode] {
        self.nodes
    }

    /// Position in [`Self::nodes`] of the credential named `said`.
    pub(crate) fn position(&self, said: &Said<'_>) -> Option<usize> {
        self.by_said
            .binary_search_by(|position| cmp_said(self.nodes[*position].said(), said))
            .ok()
            .and_then(|rank| self.by_said.get(rank))
            .copied()
    }

    /// The credential named `said`.
    pub(crate) fn node(&self, said: &Said<'_>) -> Option<&'g VerifiedGraphNode> {
        self.position(said)
            .and_then(|position| self.nodes.get(position))
    }
}

/// The disclosed attributes of `credential`, or `None` if it has none or they are compacted.
pub(crate) fn attributes_view(credential: &Acdc<'_>, limits: JsonLimits) -> Option<JsonObjectView> {
    match credential.attributes()? {
        AcdcField::Said(_) => None,
        AcdcField::Block(block) => JsonObjectView::parse(block.payload().as_bytes(), limits).ok(),
    }
}

/// Credential bodies and what the caller supplied to read them with.
pub(crate) struct CredentialSources<'a> {
    pub(crate) root: &'a [u8],
    pub(crate) chain: &'a [&'a [u8]],
    pub(crate) schemas: &'a [&'a dyn CredentialSchema],
    pub(crate) openings: &'a [BlidAttributeBlock<'a>],
    pub(crate) custom_schema_policy: CustomSchemaPolicy,
}

/// Verified evidence the credentials are judged against.
pub(crate) struct GraphEvidence<'a> {
    pub(crate) kels: &'a KelBundle,
    pub(crate) ledger: &'a TelLedger,
    pub(crate) horizon: StandingHorizon,
}

impl GraphEvidence<'_> {
    /// Registry evidence for `credential`, if it names a registry.
    pub(crate) fn standing<'l>(
        &'l self,
        credential: &Acdc<'_>,
        openings: &'l [BlidAttributeBlock<'l>],
    ) -> CredentialStanding<'l> {
        match credential.registry() {
            Some(AcdcField::Said(registry)) => {
                self.ledger
                    .standing(registry, credential.said(), openings, self.horizon)
            }
            Some(AcdcField::Block(_)) | None => CredentialStanding::Unrecorded,
        }
    }
}

/// Which graphs are admitted.
pub(crate) struct GraphShape {
    pub(crate) registry: RegistryRequirement,
    pub(crate) max_edges_per_credential: usize,
}

/// Why a credential graph was refused.
#[derive(Debug)]
pub(crate) enum GraphError {
    Verification(CredentialVerificationError),
    /// A credential's schema is not a standard one and the policy admits no other.
    UnverifiedCustomSchema,
}

impl From<CredentialVerificationError> for GraphError {
    fn from(source: CredentialVerificationError) -> Self {
        Self::Verification(source)
    }
}

/// Read one credential body.
pub(crate) fn parse_credential(
    policy: VerificationPolicy,
    raw: &[u8],
) -> Result<Acdc<'_>, CredentialVerificationError> {
    if check_body_size(policy, raw).is_err() {
        return Err(CredentialVerificationError::ResourceLimit);
    }
    Acdc::deserialize(raw, policy.frame_limits().json)
        .map_err(|source| CredentialVerificationError::Schema(SchemaError::Codec(source)))
}

/// Validator chosen for one credential.
enum ChosenSchema<'a> {
    Supplied(&'a dyn CredentialSchema),
    Pinned(Box<SaidPinnedSchema>),
    Absent,
}

/// One credential with the evidence it borrows during verification.
struct PreparedCredential<'a> {
    raw: &'a [u8],
    said_text: String,
    schema: ChosenSchema<'a>,
    issuer_state: Option<KeyState<'a>>,
    standing: CredentialStanding<'a>,
}

impl<'a> PreparedCredential<'a> {
    fn new(
        policy: VerificationPolicy,
        sources: &CredentialSources<'a>,
        evidence: &'a GraphEvidence<'a>,
        raw: &'a [u8],
    ) -> Result<Self, CredentialVerificationError> {
        let credential = parse_credential(policy, raw)?;
        Ok(Self {
            raw,
            said_text: credential.said().to_qb64(),
            schema: choose_schema(sources, &credential),
            issuer_state: evidence
                .kels
                .kel(credential.issuer())
                .map(|kel| kel.state()),
            standing: evidence.standing(&credential, sources.openings),
        })
    }

    fn evidence(&self) -> CredentialEvidence<'_, 'a> {
        let schema: Option<&dyn CredentialSchema> = match &self.schema {
            ChosenSchema::Supplied(schema) => Some(*schema),
            ChosenSchema::Pinned(schema) => Some(schema.as_ref()),
            ChosenSchema::Absent => None,
        };
        let issuer = self.issuer_state.as_ref();
        match self.standing {
            CredentialStanding::Unrecorded => {
                CredentialEvidence::from_host_accepted(self.raw, schema, None, None, issuer)
            }
            CredentialStanding::Transaction {
                registry,
                credential,
                ..
            } => CredentialEvidence::from_host_accepted(
                self.raw,
                schema,
                Some(registry),
                credential,
                issuer,
            ),
            CredentialStanding::Blindable {
                registry, opening, ..
            } => CredentialEvidence::from_host_accepted(self.raw, schema, None, None, issuer)
                .with_blindable_registry(registry, opening),
        }
    }
}

fn choose_schema<'a>(sources: &CredentialSources<'a>, credential: &Acdc<'_>) -> ChosenSchema<'a> {
    let AcdcField::Said(schema) = credential.schema() else {
        return ChosenSchema::Absent;
    };
    let schema = schema.clone().into_static();
    let standard = standard_schema(&schema);
    if standard.is_none() && sources.custom_schema_policy == CustomSchemaPolicy::RejectUnknown {
        return ChosenSchema::Absent;
    }
    sources
        .schemas
        .iter()
        .find(|supplied| *supplied.said() == schema)
        .map(|supplied| ChosenSchema::Supplied(*supplied))
        .or_else(|| {
            standard.map(|said| ChosenSchema::Pinned(Box::new(SaidPinnedSchema::from_said(said))))
        })
        .unwrap_or(ChosenSchema::Absent)
}

/// Refuse the graph if an issuer's log seals a later registry event about one of its
/// credentials than the last one presented. The absent event might be a revocation.
fn check_no_update_withheld(
    graph: &VerifiedCredentialGraph,
    evidence: &GraphEvidence<'_>,
) -> Result<(), CredentialError> {
    // Credentials share registries, and each head needs only one look at the seals.
    let mut heads: BTreeMap<EventCoordinate, &VerifiedKel> = BTreeMap::new();
    for credential in graph.nodes().iter().map(VerifiedGraphNode::credential) {
        let registry = match credential.registry() {
            Some(AcdcField::Said(registry)) => registry,
            Some(AcdcField::Block(_)) => return Err(CredentialError::MissingRegistryReference),
            None => continue,
        };
        let issuer = evidence
            .kels
            .kel(credential.issuer())
            .ok_or(CredentialError::MissingIssuerState)?;
        heads.extend(
            evidence
                .ledger
                .heads(registry, credential.said())
                .map(|head| (head, issuer)),
        );
    }
    heads
        .iter()
        .find_map(|(head, issuer)| issuer.sealed_after(head))
        .map_or(Ok(()), |_withheld| {
            Err(CredentialError::MissingCredentialState)
        })
}

/// Verify the credential in `sources.root` and everything its edges reach.
pub(crate) fn verify_graph<'a>(
    policy: VerificationPolicy,
    sources: &CredentialSources<'a>,
    evidence: &'a GraphEvidence<'a>,
    shape: &GraphShape,
) -> Result<VerifiedCredentialGraph, GraphError> {
    // Refused before any body is parsed.
    if sources.chain.len() >= MAX_GRAPH_NODES {
        return Err(CredentialVerificationError::ResourceLimit.into());
    }
    let root = PreparedCredential::new(policy, sources, evidence, sources.root)?;
    let chain = sources
        .chain
        .iter()
        .map(|raw| PreparedCredential::new(policy, sources, evidence, raw))
        .collect::<Result<Vec<_>, _>>()?;
    let chain_evidence: Vec<ChainCredential<'_, '_>> = chain
        .iter()
        .map(|prepared| ChainCredential {
            said: &prepared.said_text,
            evidence: prepared.evidence(),
        })
        .collect();
    let profile = CredentialProfile::standard()
        .with_registry_requirement(shape.registry)
        .with_max_edges_per_credential(shape.max_edges_per_credential)
        .with_di2i(Di2iSupport::Verified {
            delegations: evidence.kels.delegations(),
            max_delegation_depth: policy.max_delegation_depth_limit(),
        });
    let limits = CredentialVerificationLimits {
        json: policy.frame_limits().json,
        max_document_bytes: MAX_WIRE_FRAME_BYTES,
        max_nodes: MAX_GRAPH_NODES,
        max_chain_depth: MAX_GRAPH_DEPTH,
    };
    let graph = CredentialVerifier::verify_graph_with_profile(
        &root.evidence(),
        &chain_evidence,
        &profile,
        limits,
    )
    .map_err(|source| match (source, sources.custom_schema_policy) {
        // Every standard schema has a validator, so the one missing is not standard.
        (CredentialVerificationError::MissingSchema, CustomSchemaPolicy::RejectUnknown) => {
            GraphError::UnverifiedCustomSchema
        }
        (source, _) => GraphError::Verification(source),
    })?;
    check_no_update_withheld(&graph, evidence).map_err(CredentialVerificationError::Status)?;
    Ok(graph)
}
