//! Conversion between Selo's role-branded identifiers and Bombay's mesh
//! identifiers.
//!
//! `bombay-rs 0.20.0` builds `NodeAid` and `PrincipalAid` over `keri-events 0.6`,
//! a different crate instance from the `keri-events 0.7` Selo verifies with. The
//! two share no type, only the canonical qualified Base64 text of an identifier,
//! so that text is the bridge and each side re-validates it.

use std::sync::Arc;

use bombay::ports::identity::{CallContext, IdentifierError, NodeAid, PrincipalAid};
use selo_core::{ControllerAid, DeviceNodeAid, InfraNodeAid, RoleIdentifierError};

/// Failure converting an identifier across the mesh boundary.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MeshAidError {
    /// Bombay refused the identifier's canonical text.
    #[error("mesh identifier refused: {source}")]
    Mesh {
        /// Bombay's parse failure, shared because Bombay's error is not itself cloneable.
        #[source]
        source: Arc<IdentifierError>,
    },
    /// The mesh identifier does not satisfy the Selo role.
    #[error("mesh identifier does not satisfy the role: {source}")]
    Role {
        /// Selo's role admission failure.
        #[source]
        source: RoleIdentifierError,
    },
}

/// What the text of a mesh principal's identifier says about its Selo role.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrincipalRole {
    /// A non-transferable basic prefix: the identifier is the key.
    Infra(InfraNodeAid),
    /// A transferable basic prefix, which only a controller is identified by: a delegated
    /// device is always self-addressing.
    Controller(ControllerAid),
    /// A self-addressing identifier: a controller or one of a controller's delegated devices.
    ///
    /// The text does not say which. That is a fact of the identifier's key event log, so this
    /// variant brands nothing; a caller that expects a device asks
    /// [`principal_device_node`] and compares the result with the device it serves.
    SelfAddressing,
}

fn mesh_node(qb64: &str) -> Result<NodeAid, MeshAidError> {
    qb64.parse().map_err(refused_by_mesh)
}

fn refused_by_mesh(source: IdentifierError) -> MeshAidError {
    MeshAidError::Mesh {
        source: Arc::new(source),
    }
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
    aid.to_qb64().parse().map_err(refused_by_mesh)
}

/// The mesh principal a device acts as when it calls under its own identifier.
///
/// # Errors
/// Returns [`MeshAidError::Mesh`] if Bombay refuses the identifier.
pub fn device_principal(aid: &DeviceNodeAid) -> Result<PrincipalAid, MeshAidError> {
    aid.to_qb64().parse().map_err(refused_by_mesh)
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
/// Returns [`MeshAidError::Role`] if the node is not a self-addressing identifier.
pub fn device_node_aid(node: &NodeAid) -> Result<DeviceNodeAid, MeshAidError> {
    DeviceNodeAid::parse(&node.to_qb64()).map_err(|source| MeshAidError::Role { source })
}

/// The device identifier a mesh principal designates.
///
/// This brands the principal's text only. It establishes that the principal can be a device,
/// not that it is one: a self-addressing controller passes too, so the result is for
/// comparison with a device the caller already serves.
///
/// # Errors
/// Returns [`MeshAidError::Role`] if the principal is not a self-addressing identifier.
pub fn principal_device_node(principal: &PrincipalAid) -> Result<DeviceNodeAid, MeshAidError> {
    DeviceNodeAid::parse(&principal.to_qb64()).map_err(|source| MeshAidError::Role { source })
}

/// The device identifier the verified caller of `call` designates.
///
/// A device mailbox compares this with the device its call was routed to before it serves a
/// fetch or an acknowledgement.
///
/// # Errors
/// Returns [`MeshAidError::Role`] if the calling principal is not a self-addressing identifier.
pub fn caller_device_node(call: &CallContext) -> Result<DeviceNodeAid, MeshAidError> {
    principal_device_node(&call.caller().principal)
}

/// Classify a mesh principal by what its identifier's text establishes.
///
/// # Errors
/// Returns [`MeshAidError::Role`] if the principal's text is not a canonical identifier.
pub fn principal_role(principal: &PrincipalAid) -> Result<PrincipalRole, MeshAidError> {
    let text = principal.to_qb64();
    match InfraNodeAid::parse(&text) {
        Ok(infra) => Ok(PrincipalRole::Infra(infra)),
        Err(RoleIdentifierError::TransferableInfraPrefix) => ControllerAid::parse(&text)
            .map(PrincipalRole::Controller)
            .map_err(|source| MeshAidError::Role { source }),
        Err(
            RoleIdentifierError::Malformed
            | RoleIdentifierError::NonTransferableController
            | RoleIdentifierError::DeviceNotSelfAddressing,
        ) => DeviceNodeAid::parse(&text)
            .map(|_self_addressing| PrincipalRole::SelfAddressing)
            .map_err(|source| MeshAidError::Role { source }),
    }
}
