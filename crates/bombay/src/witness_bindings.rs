//! Which mesh node each witness receipts from.
//!
//! A witness is named by the key it signs receipts with, and a mesh node by the key it signs
//! mesh proofs with. Bombay admits no post-quantum node key, so a witness that receipts with
//! one is reached at a node of another name, and a peer must pin which.

use std::collections::BTreeMap;

use selo_core::InfraNodeAid;
use serde::{Deserialize, Serialize};

use crate::mesh_aid::{MeshAidError, infra_mesh_node};

/// One witness and the mesh node it is reached at.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessPeerRef {
    /// Mesh node the witness serves from and publishes as.
    pub transport: InfraNodeAid,
    /// Identifier the witness signs receipts as.
    pub witness: InfraNodeAid,
}

impl WitnessPeerRef {
    /// Parse `<transport_aid>=<witness_aid>`, or a bare `<aid>` that is both.
    ///
    /// # Errors
    /// Returns [`WitnessBindingError::MalformedSpec`] if `spec` has neither form,
    /// [`WitnessBindingError::InvalidTransportNode`] if the transport is not a non-transferable
    /// identifier Bombay admits as a node, or [`WitnessBindingError::InvalidWitnessAid`] if the
    /// witness is not a non-transferable identifier.
    pub fn parse(spec: &str) -> Result<Self, WitnessBindingError> {
        let Some((transport, witness)) = spec.split_once('=') else {
            let transport = parse_transport(spec)?;
            return Ok(Self {
                witness: transport.clone(),
                transport,
            });
        };
        if witness.is_empty() || witness.contains('=') {
            return Err(WitnessBindingError::MalformedSpec);
        }
        Ok(Self {
            transport: parse_transport(transport)?,
            witness: InfraNodeAid::parse(witness)
                .map_err(|_source| WitnessBindingError::InvalidWitnessAid)?,
        })
    }
}

/// The identifier `text` spells, if a mesh node can be addressed by it.
fn parse_transport(text: &str) -> Result<InfraNodeAid, WitnessBindingError> {
    if text.is_empty() {
        return Err(WitnessBindingError::MalformedSpec);
    }
    let transport = InfraNodeAid::parse(text).map_err(|source| MeshAidError::Role { source })?;
    infra_mesh_node(&transport)?;
    Ok(transport)
}

/// Why witness peers do not form a one-to-one pairing.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum WitnessBindingError {
    /// The text is not `<transport_aid>=<witness_aid>` or `<aid>`.
    #[error("witness peer spec is empty or malformed")]
    MalformedSpec,
    /// The transport identifier cannot address a mesh node.
    #[error("witness transport identifier refused as a Bombay NodeAid: {0}")]
    InvalidTransportNode(#[from] MeshAidError),
    /// The witness identifier is malformed or transferable.
    #[error("witness identifier is not a valid non-transferable InfraNodeAid")]
    InvalidWitnessAid,
    /// Two peers name the same mesh node.
    #[error("duplicate transport node {transport} in witness bindings")]
    DuplicateTransport {
        /// The mesh node named twice.
        transport: InfraNodeAid,
    },
    /// Two peers name the same witness.
    #[error("duplicate witness identifier {witness} in witness bindings")]
    DuplicateWitness {
        /// The witness named twice.
        witness: InfraNodeAid,
    },
}

/// One bound witness and the mesh node it is reached at, borrowed from [`WitnessBindings`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WitnessBindingRef<'a> {
    /// Mesh node the witness serves from and publishes as.
    pub transport: &'a InfraNodeAid,
    /// Identifier the witness signs receipts as.
    pub witness: &'a InfraNodeAid,
}

/// A one-to-one pairing of mesh nodes and the witnesses reached at them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WitnessBindings {
    witness_by_transport: BTreeMap<InfraNodeAid, InfraNodeAid>,
    transport_by_witness: BTreeMap<InfraNodeAid, InfraNodeAid>,
}

impl WitnessBindings {
    /// Pair every transport in `peers` with its witness.
    ///
    /// # Errors
    /// Returns [`WitnessBindingError::DuplicateTransport`] or
    /// [`WitnessBindingError::DuplicateWitness`] if `peers` names either side twice, and
    /// [`WitnessBindingError::InvalidTransportNode`] if Bombay would refuse a transport.
    pub fn try_from_peers(
        peers: impl IntoIterator<Item = WitnessPeerRef>,
    ) -> Result<Self, WitnessBindingError> {
        peers.into_iter().try_fold(Self::default(), Self::with_peer)
    }

    /// These bindings and `peer`, which must share neither side with them.
    fn with_peer(mut self, peer: WitnessPeerRef) -> Result<Self, WitnessBindingError> {
        let WitnessPeerRef { transport, witness } = peer;
        infra_mesh_node(&transport)?;
        if self.witness_by_transport.contains_key(&transport) {
            return Err(WitnessBindingError::DuplicateTransport { transport });
        }
        if self.transport_by_witness.contains_key(&witness) {
            return Err(WitnessBindingError::DuplicateWitness { witness });
        }
        self.witness_by_transport
            .insert(transport.clone(), witness.clone());
        self.transport_by_witness.insert(witness, transport);
        Ok(self)
    }

    /// Whether no witness is bound.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.witness_by_transport.is_empty()
    }

    /// Number of bound witnesses.
    #[must_use]
    pub fn len(&self) -> usize {
        self.witness_by_transport.len()
    }

    /// The witness reached at the mesh node `transport`.
    #[must_use]
    pub fn witness_for_transport(&self, transport: &InfraNodeAid) -> Option<&InfraNodeAid> {
        self.witness_by_transport.get(transport)
    }

    /// The mesh node `witness` is reached at.
    #[must_use]
    pub fn transport_for_witness(&self, witness: &InfraNodeAid) -> Option<&InfraNodeAid> {
        self.transport_by_witness.get(witness)
    }

    /// Every binding, in transport order.
    pub fn iter(&self) -> impl Iterator<Item = WitnessBindingRef<'_>> {
        self.witness_by_transport
            .iter()
            .map(|(transport, witness)| WitnessBindingRef { transport, witness })
    }
}
