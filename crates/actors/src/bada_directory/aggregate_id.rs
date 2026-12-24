//! The stream key of one controller's directory.

use std::fmt;
use std::hash::{Hash, Hasher};

use selo_core::ControllerAid;

/// Key of one controller's directory in the event store.
///
/// The key is the controller's canonical qualified Base64 text, rendered once so that the
/// store reads it as bytes without allocating.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BadaDirectoryId {
    controller: ControllerAid,
    qb64: String,
}

impl BadaDirectoryId {
    /// The controller whose directory this key names.
    #[must_use]
    pub const fn controller(&self) -> &ControllerAid {
        &self.controller
    }
}

impl From<ControllerAid> for BadaDirectoryId {
    fn from(controller: ControllerAid) -> Self {
        let qb64 = controller.to_qb64();
        Self { controller, qb64 }
    }
}

impl Hash for BadaDirectoryId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.qb64.hash(state);
    }
}

impl fmt::Display for BadaDirectoryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.qb64)
    }
}

impl AsRef<[u8]> for BadaDirectoryId {
    fn as_ref(&self) -> &[u8] {
        self.qb64.as_bytes()
    }
}
