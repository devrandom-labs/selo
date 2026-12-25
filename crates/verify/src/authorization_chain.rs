//! Authority of a presented credential, traced through its issuers' credentials to a trusted
//! root and narrowed by every caveat on the way.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use keri::{IssueePresence, RegistryRequirement, VerifiedCredentialGraph, VerifiedGraphNode};
use keri_codec::{CredentialSchema, JsonLimits};
use keri_events::{BlidAttributeBlock, Identifier, Said};
use smallvec::SmallVec;

use crate::VerificationPolicy;
use crate::caveat::{
    AttenuationViolation, CaveatDecodeError, CaveatDenial, CaveatSet, verify_edge_attenuation,
};
use crate::credential_graph::{
    CredentialIndex, CredentialSources, GraphError, GraphEvidence, GraphShape,
    ResolvedAuthorityOperator, attributes_view, verify_graph,
};
use crate::error::VerifyError;
use crate::kel_bundle::{KelBundle, KelBundleError};
use crate::known_schemas::{
    StructureViolation, check_attestations_current, check_known_structures, check_lends_authority,
    standard_schema,
};
use crate::qualified_text::identifier_text;
use crate::signature_budget::SignatureBudget;
use crate::tel_ledger::{PendingTelMessages, StandingHorizon, TelLedger};
use crate::trusted_roots::TrustedRootSet;

/// Most edges one credential of an authorization chain may hold.
pub const MAX_EDGES_PER_ACDC: usize = 8;

/// What to do with a credential whose schema is not one of the 14 standard ones.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustomSchemaPolicy {
    /// Refuse it.
    RejectUnknown,
    /// Admit it if the caller supplied a validator for its schema. The standard schemas keep
    /// their structural rules.
    AllowValidatedCustom,
}

/// A credential presented as proof of authority, with everything needed to judge it.
pub struct AuthorizationPresentation<'a> {
    /// The presented credential, as canonical JSON.
    pub leaf_acdc_json: &'a [u8],
    /// The credentials its edges reach, as canonical JSON, in any order.
    pub chain_acdc_jsons: &'a [&'a [u8]],
    /// One CESR key event log per issuer and per delegator of an issuer, in any order.
    pub kel_streams: &'a [&'a [u8]],
    /// Registry events (`vcp`, `iss`, `rev`, `rip`, `bup`, `upd`) in any order, one or more
    /// per frame.
    pub tel_frames: &'a [&'a [u8]],
    /// Openings of blinded registry updates.
    pub blindable_openings: &'a [BlidAttributeBlock<'a>],
    /// Validators for the schemas in use. A standard schema without one is checked by its
    /// SAID and its structural rules.
    pub schemas: &'a [&'a dyn CredentialSchema],
    /// Issuers trusted without a credential of their own.
    pub trusted_roots: &'a TrustedRootSet,
    /// What to do with a credential under a schema that is not standard.
    pub custom_schema_policy: CustomSchemaPolicy,
}

/// A credential whose authority rests on trusted roots.
///
/// This proves where the authority comes from, not that it is enough. Only capability grants
/// carry caveats, so a holder of a role or organization credential can issue a grant that no
/// caveat above it narrows. Before acting on a request the relying party must inspect the
/// credentials named in [`Self::authority_chain_saids`] and decide whether the role, the
/// organization and the [`Self::root_issuers`] behind them may authorize it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedAuthorizationChain {
    /// Trusted issuers the authority starts from.
    pub root_issuers: SmallVec<[Identifier<'static>; 4]>,
    /// Issuee of the presented credential.
    pub leaf_holder: Identifier<'static>,
    /// SAID of the presented credential.
    pub leaf_credential_said: Said<'static>,
    /// Every credential the authority passes through, issuers first, the presented one last.
    pub authority_chain_saids: SmallVec<[Said<'static>; 8]>,
    /// What the presented credential permits, as narrowed by every authority above it.
    ///
    /// `None` means that no capability is stated. It never means an unlimited one.
    pub effective_caveats: Option<CaveatSet>,
}

/// Why an authorization presentation was refused.
#[derive(Debug, thiserror::Error)]
pub enum AcdcVerifyError {
    /// A key event log or registry event failed verification.
    #[error("KEL or TEL stream verification failed: {0}")]
    Kel(#[source] VerifyError),
    /// A delegated key event log was presented without its delegator's.
    #[error(
        "delegated KEL {} lacks its delegator KEL anchor in bundle",
        identifier_text(delegate)
    )]
    MissingDelegatorAnchor {
        /// Identifier of the delegated log.
        delegate: Identifier<'static>,
    },
    /// A credential, its status or an edge failed verification.
    #[error("credential graph verification failed: {0}")]
    CredentialGraph(#[source] keri::CredentialVerificationError),
    /// A credential breaks the structure of its standard schema.
    #[error("credential violates structural edge or attribute rules for its schema")]
    SchemaStructuralViolation,
    /// A credential's schema is not a standard one.
    #[error("custom schema SAID is rejected under CustomSchemaPolicy::RejectUnknown")]
    UnverifiedCustomSchema,
    /// The presented credential names no issuee.
    #[error("leaf presentation credential must target a concrete issuee AID")]
    LeafNotTargeted,
    /// A credential rests on no other authority and its issuer is not trusted.
    #[error("authorization path does not terminate at a trusted root authority")]
    UntrustedAuthorityRoot,
    /// A caveat does not decode.
    #[error("malformed caveat attributes: {0}")]
    CaveatDecode(#[source] CaveatDecodeError),
    /// A credential drops the caveats of the authority it rests on.
    #[error("child credential stripped caveats present on an authority parent")]
    CaveatsStripped,
    /// A credential's caveats exceed those of the authority it rests on.
    #[error("edge caveat attenuation violated: {0}")]
    Attenuation(#[source] AttenuationViolation),
    /// The presented credential is outside its validity window, or an identity provider
    /// attestation it reaches has lapsed.
    #[error("effective caveats failed time window check: {0}")]
    TimeWindow(#[source] CaveatDenial),
}

impl From<KelBundleError> for AcdcVerifyError {
    fn from(source: KelBundleError) -> Self {
        match source {
            KelBundleError::Kel(source) => Self::Kel(source),
            KelBundleError::MissingDelegatorAnchor { delegate } => {
                Self::MissingDelegatorAnchor { delegate }
            }
        }
    }
}

impl From<GraphError> for AcdcVerifyError {
    fn from(source: GraphError) -> Self {
        match source {
            GraphError::Verification(source) => Self::CredentialGraph(source),
            GraphError::UnverifiedCustomSchema => Self::UnverifiedCustomSchema,
        }
    }
}

impl From<StructureViolation> for AcdcVerifyError {
    fn from(source: StructureViolation) -> Self {
        match source {
            StructureViolation::Shape => Self::SchemaStructuralViolation,
            StructureViolation::Caveats(source) => Self::CaveatDecode(source),
        }
    }
}

pub(crate) fn verify(
    policy: VerificationPolicy,
    presentation: &AuthorizationPresentation<'_>,
    eval_unix_s: u64,
) -> Result<VerifiedAuthorizationChain, AcdcVerifyError> {
    let graph = verify_presented_graph(policy, presentation)?;
    let limits = policy.frame_limits().json;
    let index = CredentialIndex::new(&graph);
    check_known_structures(&index, limits)?;
    // The presented credential is the root of the graph, which lists it last.
    let leaf = index
        .nodes()
        .last()
        .ok_or(AcdcVerifyError::UntrustedAuthorityRoot)?;
    let IssueePresence::Targeted(leaf_holder) = leaf.issuee() else {
        return Err(AcdcVerifyError::LeafNotTargeted);
    };
    let authority = trace_authority(&index, presentation.trusted_roots, limits)?;
    if let Some(caveats) = &authority.leaf_caveats {
        caveats
            .core()
            .admit_time(eval_unix_s)
            .map_err(AcdcVerifyError::TimeWindow)?;
    }
    check_attestations_current(&index, limits, eval_unix_s).map_err(AcdcVerifyError::TimeWindow)?;
    Ok(VerifiedAuthorizationChain {
        root_issuers: authority.root_issuers,
        leaf_holder: leaf_holder.clone(),
        leaf_credential_said: leaf.said().clone(),
        authority_chain_saids: authority.credentials,
        effective_caveats: authority.leaf_caveats,
    })
}

fn verify_presented_graph(
    policy: VerificationPolicy,
    presentation: &AuthorizationPresentation<'_>,
) -> Result<VerifiedCredentialGraph, AcdcVerifyError> {
    let mut budget = SignatureBudget::new(policy.max_signature_verification_count());
    let kels = KelBundle::verify(policy, presentation.kel_streams, &mut budget)?;
    let ledger = PendingTelMessages::parse(policy, presentation.tel_frames, &mut budget)
        .and_then(|pending| TelLedger::verify(policy, &pending, &kels))
        .map_err(AcdcVerifyError::Kel)?;
    let graph = verify_graph(
        policy,
        &CredentialSources {
            root: presentation.leaf_acdc_json,
            chain: presentation.chain_acdc_jsons,
            schemas: presentation.schemas,
            openings: presentation.blindable_openings,
            custom_schema_policy: presentation.custom_schema_policy,
        },
        &GraphEvidence {
            kels: &kels,
            ledger: &ledger,
            horizon: StandingHorizon::Head,
        },
        &GraphShape {
            registry: RegistryRequirement::Required,
            max_edges_per_credential: MAX_EDGES_PER_ACDC,
        },
    )?;
    Ok(graph)
}

/// Where a presented credential's authority comes from.
struct TracedAuthority {
    root_issuers: SmallVec<[Identifier<'static>; 4]>,
    credentials: SmallVec<[Said<'static>; 8]>,
    leaf_caveats: Option<CaveatSet>,
}

/// Walk the authority edges from the trusted roots to the presented credential.
///
/// The graph lists every credential after the ones it points at, so one backward pass finds
/// the credentials that lend the leaf authority and one forward pass judges each of them
/// after its parents.
fn trace_authority(
    index: &CredentialIndex<'_>,
    trusted_roots: &TrustedRootSet,
    limits: JsonLimits,
) -> Result<TracedAuthority, AcdcVerifyError> {
    let mut root_issuers = SmallVec::new();
    let mut credentials = SmallVec::new();
    let mut caveats_by_position: BTreeMap<usize, CaveatSet> = BTreeMap::new();
    let mut leaf_caveats = None;
    for position in authority_positions(index) {
        let Some(node) = index.nodes().get(position) else {
            continue;
        };
        let parents = authority_parents(index, node);
        check_custom_schema_parents(index, node, &parents)?;
        if parents.is_empty() {
            admit_root_issuer(node.credential().issuer(), trusted_roots, &mut root_issuers)?;
        }
        let caveats = declared_caveats(node, limits)?;
        parents
            .iter()
            .filter_map(|parent| caveats_by_position.get(parent))
            .try_for_each(|parent| check_attenuation(parent, caveats.as_ref()))?;
        credentials.push(node.said().clone());
        leaf_caveats.clone_from(&caveats);
        if let Some(caveats) = caveats {
            caveats_by_position.insert(position, caveats);
        }
    }
    Ok(TracedAuthority {
        root_issuers,
        credentials,
        leaf_caveats,
    })
}

/// Positions of the credentials the presented one draws authority through, itself included.
fn authority_positions(index: &CredentialIndex<'_>) -> BTreeSet<usize> {
    let leaf = index.nodes().len().checked_sub(1);
    let mut reached: BTreeSet<usize> = leaf.into_iter().collect();
    for (position, node) in index.nodes().iter().enumerate().rev() {
        if reached.contains(&position) {
            reached.extend(authority_parents(index, node));
        }
    }
    reached
}

/// Positions of the credentials `node` draws authority from.
fn authority_parents(index: &CredentialIndex<'_>, node: &VerifiedGraphNode) -> Vec<usize> {
    node.edges()
        .iter()
        .filter_map(|edge| {
            let position = index.position(edge.target_said())?;
            let target = index.nodes().get(position)?;
            match ResolvedAuthorityOperator::of(edge, target) {
                ResolvedAuthorityOperator::I2I | ResolvedAuthorityOperator::Di2I => Some(position),
                ResolvedAuthorityOperator::NonAuthorityNi2I => None,
            }
        })
        .collect()
}

/// Require every standard credential among the `parents` of a custom-schema `node` to be one
/// that lends authority. The structure of a standard `node` already fixes its parents.
fn check_custom_schema_parents(
    index: &CredentialIndex<'_>,
    node: &VerifiedGraphNode,
    parents: &[usize],
) -> Result<(), StructureViolation> {
    if standard_schema(node.schema_said()).is_some() {
        return Ok(());
    }
    parents
        .iter()
        .filter_map(|position| index.nodes().get(*position))
        .try_for_each(check_lends_authority)
}

/// Accept the issuer of a credential that rests on no other authority only if it is trusted.
fn admit_root_issuer(
    issuer: &Identifier<'static>,
    trusted_roots: &TrustedRootSet,
    root_issuers: &mut SmallVec<[Identifier<'static>; 4]>,
) -> Result<(), AcdcVerifyError> {
    if !trusted_roots.as_slice().contains(issuer) {
        return Err(AcdcVerifyError::UntrustedAuthorityRoot);
    }
    if !root_issuers.contains(issuer) {
        root_issuers.push(issuer.clone());
    }
    Ok(())
}

/// The caveats `node` declares. Attributes that cannot be read might hide one.
fn declared_caveats(
    node: &VerifiedGraphNode,
    limits: JsonLimits,
) -> Result<Option<CaveatSet>, AcdcVerifyError> {
    let attributes = attributes_view(node.credential(), limits)
        .ok_or(AcdcVerifyError::SchemaStructuralViolation)?;
    CaveatSet::from_attributes_view(&attributes).map_err(AcdcVerifyError::CaveatDecode)
}

fn check_attenuation(parent: &CaveatSet, child: Option<&CaveatSet>) -> Result<(), AcdcVerifyError> {
    let child = child.ok_or(AcdcVerifyError::CaveatsStripped)?;
    verify_edge_attenuation(parent, child)
        .map(|_narrowed| ())
        .map_err(AcdcVerifyError::Attenuation)
}
