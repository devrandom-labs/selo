//! Conversion between Selo's role-branded identifiers and Bombay's mesh
//! identifiers.
//!
//! `bombay-rs 0.20.0` builds `NodeAid` and `PrincipalAid` over `keri-events 0.6`,
//! a different crate instance from the `keri-events 0.7` Selo verifies with. The
//! two share no type, only the canonical qualified Base64 text of an identifier,
//! so that text is the bridge and each side re-validates it.

use bombay::ports::identity::{IdentifierError, NodeAid, PrincipalAid};
use keri_events::Identifier;
use selo_core::{ControllerAid, DeviceNodeAid, InfraNodeAid, RoleIdentifierError};

/// Failure converting an identifier across the mesh boundary.
#[derive(Debug, thiserror::Error)]
pub enum MeshAidError {
    /// Bombay refused the identifier's canonical text.
    #[error("mesh identifier refused: {source}")]
    Mesh {
        /// Bombay's parse failure.
        #[source]
        source: IdentifierError,
    },
    /// The mesh identifier does not satisfy the Selo role.
    #[error("mesh identifier does not satisfy the role: {source}")]
    Role {
        /// Selo's role admission failure.
        #[source]
        source: RoleIdentifierError,
    },
}

/// What a mesh principal is under Selo's roles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrincipalRole {
    /// A non-transferable basic prefix: the identifier is the key.
    Infra(InfraNodeAid),
    /// A transferable identifier whose key authority lives in a key event log.
    Controller(ControllerAid),
}

fn mesh_node(qb64: &str) -> Result<NodeAid, MeshAidError> {
    qb64.parse().map_err(|source| MeshAidError::Mesh { source })
}

/// The mesh node an infrastructure identifier addresses.
///
/// # Errors
/// Returns [`MeshAidError::Mesh`] if Bombay refuses the identifier.
pub fn infra_mesh_node(aid: &InfraNodeAid) -> Result<NodeAid, MeshAidError> {
    mesh_node(&aid.to_qb64())
}

/// The mesh node a device identifier addresses.
///
/// # Errors
/// Returns [`MeshAidError::Mesh`] if Bombay refuses the identifier.
pub fn device_mesh_node(aid: &DeviceNodeAid) -> Result<NodeAid, MeshAidError> {
    mesh_node(&aid.to_qb64())
}

/// The mesh principal a controller identifier acts as.
///
/// # Errors
/// Returns [`MeshAidError::Mesh`] if Bombay refuses the identifier.
pub fn controller_mesh_principal(aid: &ControllerAid) -> Result<PrincipalAid, MeshAidError> {
    aid.to_qb64()
        .parse()
        .map_err(|source| MeshAidError::Mesh { source })
}

/// The infrastructure identifier a mesh node carries.
///
/// # Errors
/// Returns [`MeshAidError::Role`] if the node is not a non-transferable basic prefix.
pub fn infra_node_aid(node: &NodeAid) -> Result<InfraNodeAid, MeshAidError> {
    InfraNodeAid::parse(&node.to_qb64()).map_err(|source| MeshAidError::Role { source })
}

/// The device identifier a mesh node carries.
///
/// # Errors
/// Returns [`MeshAidError::Role`] if the node's text is not a canonical identifier.
pub fn device_node_aid(node: &NodeAid) -> Result<DeviceNodeAid, MeshAidError> {
    DeviceNodeAid::parse(&node.to_qb64()).map_err(|source| MeshAidError::Role { source })
}

/// Classify a mesh principal under Selo's roles.
///
/// # Errors
/// Returns [`MeshAidError::Role`] if the principal's text is not a canonical identifier.
pub fn principal_role(principal: &PrincipalAid) -> Result<PrincipalRole, MeshAidError> {
    let controller = ControllerAid::parse(&principal.to_qb64())
        .map_err(|source| MeshAidError::Role { source })?;
    match controller.as_identifier() {
        Identifier::Basic(prefix) if !prefix.code().is_transferable() => {
            InfraNodeAid::new(prefix.clone())
                .map(PrincipalRole::Infra)
                .map_err(|source| MeshAidError::Role { source })
        }
        Identifier::Basic(_) | Identifier::SelfAddressing(_) => {
            Ok(PrincipalRole::Controller(controller))
        }
    }
}
