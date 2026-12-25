//! `ToIP` dossiers: an untargeted credential whose edges gather other credentials as evidence,
//! judged as of one instant.

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use keri::{
    CredentialError, CredentialVerificationError, Disposition, EvidenceKind, IssueePresence,
    RegistryRequirement, UtcTimestamp, VerifiedCredentialGraph, VerifiedGraphNode,
};
use keri_codec::{CredentialSchema, ExnAttributes, JsonLimits, JsonObjectView};
use keri_events::{BlidAttributeBlock, Identifier, Said, Seal};

use crate::VerificationPolicy;
use crate::authorization_chain::CustomSchemaPolicy;
use crate::credential_graph::{
    CredentialIndex, CredentialSources, GraphError, GraphEvidence, GraphShape, attributes_view,
    parse_credential, verify_graph,
};
use crate::envelope::verify_signed_message_within;
use crate::error::VerifyError;
use crate::kel::VerifiedKel;
use crate::kel_bundle::{KelBundle, KelBundleError};
use crate::known_schemas::{StructureViolation, check_known_structures};
use crate::signature_budget::SignatureBudget;
use crate::tel_ledger::{PendingTelMessages, StandingHorizon, TelLedger};

const NANOS_PER_SECOND: i128 = 1_000_000_000;

/// Attribute of a derivative message that names the dossier it derives from.
const DOSSIER_SAID_ATTRIBUTE: &str = "dossier_said";

/// Instant a dossier is judged at.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DossierHorizon {
    /// The latest presented state of every credential, read at `eval_time`.
    CurrentHead {
        /// The caller's clock.
        eval_time: UtcTimestamp,
    },
    /// The state every credential had at `reference_time`, by the datetimes their issuers
    /// declared.
    AtReferenceTime {
        /// The instant in question.
        reference_time: UtcTimestamp,
    },
}

impl DossierHorizon {
    const fn instant(self) -> UtcTimestamp {
        match self {
            Self::CurrentHead { eval_time } => eval_time,
            Self::AtReferenceTime { reference_time } => reference_time,
        }
    }

    const fn standing(self) -> StandingHorizon {
        match self {
            Self::CurrentHead { .. } => StandingHorizon::Head,
            Self::AtReferenceTime { reference_time } => StandingHorizon::At(reference_time),
        }
    }
}

/// A signed message built on a dossier, authenticated together with it.
///
/// Its attributes must carry the dossier's SAID as `dossier_said`. The message's route (`r`) is
/// not judged: which routes cite a dossier or bind it to a token is left to application
/// profiles, so a caller that expects one must check it.
#[derive(Clone, Copy)]
pub enum DossierDerivative<'a> {
    /// A party cites the dossier.
    Citation {
        /// The signed `exn`.
        signed_exn: &'a [u8],
        /// Verified log of its sender.
        signer_kel: &'a VerifiedKel,
    },
    /// A presenter binds the dossier to a token.
    TokenBinding {
        /// The signed `exn`.
        signed_binding_exn: &'a [u8],
        /// Verified log of its sender.
        presenter_kel: &'a VerifiedKel,
    },
}

/// Greatest age of one piece of evidence.
pub struct EvidentumFreshnessRule<'a> {
    /// Label of the dossier edge the rule applies to.
    pub edge_label: &'a str,
    /// Most seconds between the evidence's `a.dt` and the horizon.
    pub max_age_s: u64,
}

/// A dossier with everything needed to judge it.
pub struct DossierPresentation<'a> {
    /// The dossier credential, as canonical JSON.
    pub root_dossier_json: &'a [u8],
    /// The credentials its edges reach, as canonical JSON, in any order.
    pub evidentia_acdc_jsons: &'a [&'a [u8]],
    /// One CESR key event log per issuer and per delegator of an issuer, in any order.
    pub kel_streams: &'a [&'a [u8]],
    /// Registry events in any order, one or more per frame.
    pub tel_frames: &'a [&'a [u8]],
    /// Openings of blinded registry updates.
    pub blindable_openings: &'a [BlidAttributeBlock<'a>],
    /// Validators for the schemas in use.
    pub schemas: &'a [&'a dyn CredentialSchema],
    /// What to do with a credential under a schema that is not standard.
    pub custom_schema_policy: CustomSchemaPolicy,
    /// Age limits on the evidence.
    pub freshness_rules: &'a [EvidentumFreshnessRule<'a>],
    /// A message built on the dossier, if one is to be authenticated with it.
    pub derivative: Option<DossierDerivative<'a>>,
}

/// A dossier every part of which verified.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedDossier {
    /// SAID of the dossier credential.
    pub dossier_said: Said<'static>,
    /// Its issuer.
    pub curator_aid: Identifier<'static>,
    /// Every credential the dossier reaches, each before the ones that point at it.
    pub evidentia_saids: Vec<Said<'static>>,
}

/// Why a dossier can be neither accepted nor refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IndeterminateReason {
    /// Evidence that could still arrive was not presented.
    MissingEvidence(EvidenceKind),
    /// Nothing dates the credential: a key event log orders its events and does not time them.
    MissingTemporalAnchor {
        /// The undated credential.
        credential_said: Said<'static>,
    },
}

/// Verdict on a dossier that was not refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DossierOutcome {
    /// Every part verified.
    Valid(VerifiedDossier),
    /// The presented evidence does not decide.
    Indeterminate(IndeterminateReason),
}

/// Why a dossier was refused.
#[derive(Debug, thiserror::Error)]
pub enum DossierVerifyError {
    /// A key event log, registry event or derivative message failed verification.
    #[error("KEL or TEL stream verification failed: {0}")]
    Kel(#[source] VerifyError),
    /// A delegated key event log was presented without its delegator's.
    #[error("delegated KEL lacks its delegator KEL anchor in bundle")]
    MissingDelegatorAnchor,
    /// The dossier names an issuee or hides whether it does.
    #[error("root dossier credential must be untargeted (no a.i issuee)")]
    RootMustBeUntargeted,
    /// An edge does not say which schema its target has.
    #[error("every dossier edge must declare an explicit schema SAID constraint (`s`)")]
    MissingEdgeSchema,
    /// A credential names no registry and its issuer never sealed it.
    #[error("unregistered dossier node {} is not sealed in its issuer's verified KEL", said.to_qb64())]
    UnanchoredUnregisteredNode {
        /// The unsealed credential.
        said: Said<'static>,
    },
    /// A credential, its status or an edge failed verification.
    #[error("credential graph verification failed: {0}")]
    CredentialGraph(#[source] CredentialVerificationError),
    /// A credential breaks the structure of its standard schema.
    #[error("schema structural violation")]
    SchemaStructuralViolation,
    /// A credential's schema is not a standard one.
    #[error("unverified custom schema")]
    UnverifiedCustomSchema,
    /// A datetime does not parse, lies after the horizon, or is too old for a freshness rule.
    #[error("node timestamp is missing, malformed, in the future of reference time, or stale")]
    TemporalViolation,
    /// A credential was revoked at the horizon.
    #[error("credential was already revoked at or before the reference horizon")]
    RevokedAtHorizon,
    /// The derivative message does not name this dossier.
    #[error("dossier derivative citation or token binding failed verification")]
    DerivativeMismatch,
}

impl From<KelBundleError> for DossierVerifyError {
    fn from(source: KelBundleError) -> Self {
        match source {
            KelBundleError::Kel(source) => Self::Kel(source),
            KelBundleError::MissingDelegatorAnchor { .. } => Self::MissingDelegatorAnchor,
        }
    }
}

impl From<StructureViolation> for DossierVerifyError {
    fn from(source: StructureViolation) -> Self {
        match source {
            StructureViolation::Shape | StructureViolation::Caveats(_) => {
                Self::SchemaStructuralViolation
            }
        }
    }
}

pub(crate) fn verify(
    policy: VerificationPolicy,
    presentation: &DossierPresentation<'_>,
    horizon: DossierHorizon,
) -> Result<DossierOutcome, DossierVerifyError> {
    check_untargeted_root(policy, presentation.root_dossier_json)?;
    let mut budget = SignatureBudget::new(policy.max_signature_verification_count());
    let kels = KelBundle::verify(policy, presentation.kel_streams, &mut budget)?;
    let ledger = PendingTelMessages::parse(policy, presentation.tel_frames, &mut budget)
        .and_then(|pending| TelLedger::verify(policy, &pending, &kels))
        .map_err(DossierVerifyError::Kel)?;
    let evidence = GraphEvidence {
        kels: &kels,
        ledger: &ledger,
        horizon: horizon.standing(),
    };
    let graph = match verify_evidence_graph(policy, presentation, &evidence)? {
        GraphVerdict::Verified(graph) => graph,
        GraphVerdict::Awaiting(kind) => {
            return Ok(DossierOutcome::Indeterminate(
                IndeterminateReason::MissingEvidence(kind),
            ));
        }
    };
    let limits = policy.frame_limits().json;
    let index = CredentialIndex::new(&graph);
    // The dossier is the root of the graph, which lists it last.
    let Some((dossier, evidentia)) = index.nodes().split_last() else {
        return Err(DossierVerifyError::SchemaStructuralViolation);
    };
    check_known_structures(&index, limits)?;
    check_edge_schemas(&index)?;
    check_unregistered_nodes_sealed(&index, &kels)?;
    let undated = check_datetimes(&index, &evidence, presentation, horizon, limits)?;
    check_freshness(&index, dossier, presentation, horizon, limits)?;
    if let Some(derivative) = &presentation.derivative {
        authenticate_derivative(policy, derivative, dossier.said(), &mut budget)?;
    }
    Ok(undated.map_or_else(
        || {
            DossierOutcome::Valid(VerifiedDossier {
                dossier_said: dossier.said().clone(),
                curator_aid: dossier.credential().issuer().clone(),
                evidentia_saids: evidentia.iter().map(|node| node.said().clone()).collect(),
            })
        },
        |credential_said| {
            DossierOutcome::Indeterminate(IndeterminateReason::MissingTemporalAnchor {
                credential_said,
            })
        },
    ))
}

fn check_untargeted_root(policy: VerificationPolicy, raw: &[u8]) -> Result<(), DossierVerifyError> {
    let root = parse_credential(policy, raw).map_err(DossierVerifyError::CredentialGraph)?;
    match IssueePresence::extract(&root).map_err(DossierVerifyError::CredentialGraph)? {
        IssueePresence::Untargeted => Ok(()),
        IssueePresence::Targeted(_) | IssueePresence::Undisclosed => {
            Err(DossierVerifyError::RootMustBeUntargeted)
        }
    }
}

enum GraphVerdict {
    Verified(Box<VerifiedCredentialGraph>),
    Awaiting(EvidenceKind),
}

fn verify_evidence_graph<'a>(
    policy: VerificationPolicy,
    presentation: &DossierPresentation<'a>,
    evidence: &'a GraphEvidence<'a>,
) -> Result<GraphVerdict, DossierVerifyError> {
    let sources = CredentialSources {
        root: presentation.root_dossier_json,
        chain: presentation.evidentia_acdc_jsons,
        schemas: presentation.schemas,
        openings: presentation.blindable_openings,
        custom_schema_policy: presentation.custom_schema_policy,
    };
    let shape = GraphShape {
        registry: RegistryRequirement::Optional,
        max_edges_per_credential: usize::MAX,
    };
    match verify_graph(policy, &sources, evidence, &shape) {
        Ok(graph) => Ok(GraphVerdict::Verified(Box::new(graph))),
        Err(GraphError::UnverifiedCustomSchema) => Err(DossierVerifyError::UnverifiedCustomSchema),
        Err(GraphError::Verification(CredentialVerificationError::Status(
            CredentialError::Revoked,
        ))) => Err(DossierVerifyError::RevokedAtHorizon),
        Err(GraphError::Verification(source)) => match source.disposition() {
            Disposition::Awaiting(kind) => Ok(GraphVerdict::Awaiting(kind)),
            Disposition::Terminal | Disposition::Contested => {
                Err(DossierVerifyError::CredentialGraph(source))
            }
        },
    }
}

fn check_edge_schemas(index: &CredentialIndex<'_>) -> Result<(), DossierVerifyError> {
    index
        .nodes()
        .iter()
        .flat_map(VerifiedGraphNode::edges)
        .try_for_each(|edge| {
            edge.expected_schema()
                .map(|_schema| ())
                .ok_or(DossierVerifyError::MissingEdgeSchema)
        })
}

/// Require a seal in the issuer's own log for every credential without a registry.
///
/// One pass over the logs finds every sealed credential, so the cost does not grow with the
/// number of credentials times the number of seals.
fn check_unregistered_nodes_sealed(
    index: &CredentialIndex<'_>,
    kels: &KelBundle,
) -> Result<(), DossierVerifyError> {
    let mut sealed: BTreeSet<usize> = BTreeSet::new();
    for kel in kels.logs() {
        let snapshot = kel.state();
        let positions = kel
            .events()
            .iter()
            .flat_map(|entry| entry.event().anchors())
            .filter_map(|seal| match seal {
                Seal::Digest { d } | Seal::Event { d, .. } => index.position(d),
                _ => None,
            })
            .filter(|position| {
                index
                    .nodes()
                    .get(*position)
                    .is_some_and(|node| node.credential().issuer() == snapshot.prefix())
            });
        sealed.extend(positions);
    }
    index
        .nodes()
        .iter()
        .enumerate()
        .find(|(position, node)| {
            node.credential().registry().is_none() && !sealed.contains(position)
        })
        .map_or(Ok(()), |(_position, node)| {
            Err(DossierVerifyError::UnanchoredUnregisteredNode {
                said: node.said().clone(),
            })
        })
}

/// Refuse a credential dated after the horizon, by its attributes or by its registry.
///
/// Returns the first credential nothing dates, when the horizon needs a date.
fn check_datetimes(
    index: &CredentialIndex<'_>,
    evidence: &GraphEvidence<'_>,
    presentation: &DossierPresentation<'_>,
    horizon: DossierHorizon,
    limits: JsonLimits,
) -> Result<Option<Said<'static>>, DossierVerifyError> {
    let mut undated = None;
    for node in index.nodes() {
        let declared = declared_datetime(node, limits)?;
        let issued = evidence
            .standing(node.credential(), presentation.blindable_openings)
            .issued_at()
            .map(parse_datetime)
            .transpose()?;
        let mut datetimes = declared.iter().chain(issued.iter()).peekable();
        if datetimes.peek().is_none() && undated.is_none() {
            undated = Some(node.said().clone());
        }
        if datetimes.any(|datetime| *datetime > horizon.instant()) {
            return Err(DossierVerifyError::TemporalViolation);
        }
    }
    Ok(match horizon {
        DossierHorizon::AtReferenceTime { .. } => undated,
        DossierHorizon::CurrentHead { .. } => None,
    })
}

fn parse_datetime(text: &str) -> Result<UtcTimestamp, DossierVerifyError> {
    let Ok(datetime) = UtcTimestamp::parse(text) else {
        return Err(DossierVerifyError::TemporalViolation);
    };
    Ok(datetime)
}

/// The credential's own `a.dt`, if it discloses one.
fn declared_datetime(
    node: &VerifiedGraphNode,
    limits: JsonLimits,
) -> Result<Option<UtcTimestamp>, DossierVerifyError> {
    let Some(attributes) = attributes_view(node.credential(), limits) else {
        return Ok(None);
    };
    attributes
        .get("dt")
        .map(|value| {
            value
                .as_str()
                .ok_or(DossierVerifyError::TemporalViolation)
                .and_then(parse_datetime)
        })
        .transpose()
}

/// Apply every freshness rule. A rule whose edge is absent, or leads to evidence without a
/// datetime, is not met.
fn check_freshness(
    index: &CredentialIndex<'_>,
    dossier: &VerifiedGraphNode,
    presentation: &DossierPresentation<'_>,
    horizon: DossierHorizon,
    limits: JsonLimits,
) -> Result<(), DossierVerifyError> {
    presentation.freshness_rules.iter().try_for_each(|rule| {
        let evidentum = dossier
            .edges()
            .iter()
            .find(|edge| edge.label() == rule.edge_label)
            .and_then(|edge| index.node(edge.target_said()))
            .ok_or(DossierVerifyError::TemporalViolation)?;
        let declared =
            declared_datetime(evidentum, limits)?.ok_or(DossierVerifyError::TemporalViolation)?;
        let max_age_nanos = i128::from(rule.max_age_s).checked_mul(NANOS_PER_SECOND);
        horizon
            .instant()
            .unix_nanos()
            .checked_sub(declared.unix_nanos())
            .zip(max_age_nanos)
            .filter(|(age, max_age)| *age >= 0 && age <= max_age)
            .map(|_fresh| ())
            .ok_or(DossierVerifyError::TemporalViolation)
    })
}

fn authenticate_derivative(
    policy: VerificationPolicy,
    derivative: &DossierDerivative<'_>,
    dossier: &Said<'static>,
    budget: &mut SignatureBudget,
) -> Result<(), DossierVerifyError> {
    let (signed, sender) = match derivative {
        DossierDerivative::Citation {
            signed_exn,
            signer_kel,
        } => (signed_exn, signer_kel),
        DossierDerivative::TokenBinding {
            signed_binding_exn,
            presenter_kel,
        } => (signed_binding_exn, presenter_kel),
    };
    let envelope = verify_signed_message_within(policy, sender, signed, budget)
        .map_err(DossierVerifyError::Kel)?;
    let ExnAttributes::Block(block) = envelope.exn().attributes() else {
        return Err(DossierVerifyError::DerivativeMismatch);
    };
    JsonObjectView::parse(block.payload().as_bytes(), policy.frame_limits().json)
        .ok()
        .and_then(|attributes| {
            attributes
                .get_str(DOSSIER_SAID_ATTRIBUTE)
                .filter(|cited| *cited == dossier.to_qb64())
                .map(|_cited| ())
        })
        .ok_or(DossierVerifyError::DerivativeMismatch)
}
