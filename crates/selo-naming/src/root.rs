//! Plane roots: the AID-pure namespace roots (law L5).

use crate::id::Aid;

/// The plane roots of one AID. The root depends on the AID only — key
/// rotation and incarnation changes never alter it (law L5).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Root {
    aid: Aid,
}

/// Constructs the plane roots for `aid`.
#[must_use]
pub fn root(aid: &Aid) -> Root {
    Root { aid: aid.clone() }
}

impl Root {
    /// The AID this root was built from.
    #[must_use]
    pub const fn aid(&self) -> &Aid {
        &self.aid
    }

    /// The agents-plane root: `agents/<aid>`.
    #[must_use]
    pub fn agents(&self) -> String {
        format!("agents/{}", self.aid)
    }

    /// The keri-plane root: `keri/<aid>`.
    #[must_use]
    pub fn keri(&self) -> String {
        format!("keri/{}", self.aid)
    }
}
