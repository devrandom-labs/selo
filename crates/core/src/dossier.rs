//! Assembles dossiers: credentials without a subject whose edges name the evidence a curator
//! vouches for.

use alloc::vec::Vec;
use core::convert::Infallible;

use keri_codec::{AcdcBuilder, CodecError, EdgeOperator, EdgeRule, SerializedAcdc};
use keri_events::{Identifier, Said, Seal};
use selo_verify::VerifiedKel;

use crate::controller::{AnchoredInteraction, ControllerLedger, interact};
use crate::custody::Signer;
use crate::error::ControllerError;

/// Builds one dossier.
///
/// A dossier has at least one edge, and every edge states the schema of the credential it
/// points to.
#[derive(Clone, Debug)]
pub struct DossierBuilder {
    curator: Identifier<'static>,
    acdc: AcdcBuilder,
    evidence: DossierEvidence,
}

/// Whether the dossier has edges yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DossierEvidence {
    Missing,
    Linked,
}

/// A dossier and the interaction that anchors it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedDossierAnchor {
    /// The finished dossier.
    pub dossier: SerializedAcdc,
    /// Interaction to commit to the curator's log.
    pub anchored_interaction: AnchoredInteraction,
}

/// Failure to build or anchor a dossier.
#[derive(Debug, thiserror::Error)]
pub enum DossierBuildError<E: core::error::Error> {
    /// An edge does not state the schema of the credential it points to.
    #[error("every dossier edge must specify a target schema SAID (`with_schema`)")]
    MissingEdgeSchema,
    /// The dossier has no edge.
    #[error("dossier must carry at least one evidentum edge")]
    EmptyEdges,
    /// The credential could not be built.
    #[error("ACDC codec error: {0}")]
    Codec(#[source] CodecError),
    /// The curator's log could not anchor the dossier.
    #[error("controller interaction staging failed: {0}")]
    Controller(#[source] ControllerError<E>),
}

impl DossierBuilder {
    /// Start a dossier that `curator` issues under the schema `schema_said`.
    #[must_use]
    pub fn new(curator: Identifier<'_>, schema_said: Said<'_>) -> Self {
        Self {
            curator: curator.clone().into_static(),
            acdc: AcdcBuilder::with_schema_said(curator, schema_said),
            evidence: DossierEvidence::Missing,
        }
    }

    /// Put the dossier under the registry `registry_said`.
    #[must_use]
    pub fn registry(self, registry_said: Said<'_>) -> Self {
        Self {
            acdc: self.acdc.registry(registry_said),
            ..self
        }
    }

    /// Set the attributes to the JSON object `attributes_json`, which must not name a subject.
    ///
    /// # Errors
    /// Returns [`CodecError`] if the text is not a JSON object, or sets a reserved field.
    pub fn untargeted_attributes(self, attributes_json: &str) -> Result<Self, CodecError> {
        Ok(Self {
            acdc: self.acdc.untargeted_attributes(attributes_json)?,
            ..self
        })
    }

    /// Set the edges, which `top_operator` combines.
    ///
    /// # Errors
    /// Returns [`DossierBuildError::EmptyEdges`] if there is none,
    /// [`DossierBuildError::MissingEdgeSchema`] if one states no schema, or
    /// [`DossierBuildError::Codec`] if they cannot be encoded.
    pub fn edges(
        self,
        top_operator: Option<EdgeOperator>,
        edges: impl IntoIterator<Item = EdgeRule<'static>>,
    ) -> Result<Self, DossierBuildError<Infallible>> {
        let edges: Vec<EdgeRule<'static>> = edges.into_iter().collect();
        if edges.is_empty() {
            return Err(DossierBuildError::EmptyEdges);
        }
        if edges.iter().any(|edge| edge.schema().is_none()) {
            return Err(DossierBuildError::MissingEdgeSchema);
        }
        Ok(Self {
            acdc: self
                .acdc
                .edges(top_operator, &edges)
                .map_err(DossierBuildError::Codec)?,
            evidence: DossierEvidence::Linked,
            ..self
        })
    }

    /// Set the rules to the JSON object `rules_json`.
    ///
    /// # Errors
    /// Returns [`CodecError`] if the text is not a rules section.
    pub fn rules(self, rules_json: &str) -> Result<Self, CodecError> {
        Ok(Self {
            acdc: self.acdc.rules_json(rules_json)?,
            ..self
        })
    }

    /// Finish the dossier without anchoring it.
    ///
    /// # Errors
    /// Returns [`DossierBuildError::EmptyEdges`] if it has no edge, or
    /// [`DossierBuildError::Codec`] if it cannot be encoded.
    pub fn build(self) -> Result<SerializedAcdc, DossierBuildError<Infallible>> {
        self.finish()
    }

    /// Finish the dossier and seal its SAID in an interaction of the curator's log.
    ///
    /// # Errors
    /// Returns what [`Self::build`] does, or [`DossierBuildError::Controller`] if
    /// `verified_kel` is not the curator's log or the interaction is refused.
    pub fn build_and_stage_anchor<S: Signer>(
        self,
        controller: &mut ControllerLedger,
        signer: &S,
        verified_kel: &VerifiedKel,
    ) -> Result<StagedDossierAnchor, DossierBuildError<S::Error>> {
        if &self.curator != verified_kel.state().prefix() {
            return Err(DossierBuildError::Controller(ControllerError::AidMismatch));
        }
        let dossier = self.finish()?;
        let seal = Seal::Digest {
            d: dossier.said().clone(),
        };
        let anchored_interaction = interact(controller, signer, verified_kel, Vec::from([seal]))
            .map_err(DossierBuildError::Controller)?;
        Ok(StagedDossierAnchor {
            dossier,
            anchored_interaction,
        })
    }

    fn finish<E: core::error::Error>(self) -> Result<SerializedAcdc, DossierBuildError<E>> {
        match self.evidence {
            DossierEvidence::Missing => Err(DossierBuildError::EmptyEdges),
            DossierEvidence::Linked => self.acdc.build().map_err(DossierBuildError::Codec),
        }
    }
}
