//! The stream key of one identifier's key event log.

use std::fmt;
use std::hash::{Hash, Hasher};

use selo_core::ControllerAid;

/// Key of one identifier's key event log in the event store.
///
/// The key is the identifier's canonical qualified Base64 text, rendered once so that the
/// store reads it as bytes without allocating.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KelAggregateId {
    subject: ControllerAid,
    qb64: String,
}

impl KelAggregateId {
    /// The identifier whose log this key names.
    #[must_use]
    pub const fn subject(&self) -> &ControllerAid {
        &self.subject
    }
}

impl From<ControllerAid> for KelAggregateId {
    fn from(subject: ControllerAid) -> Self {
        let qb64 = subject.to_qb64();
        Self { subject, qb64 }
    }
}

impl Hash for KelAggregateId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.qb64.hash(state);
    }
}

impl fmt::Display for KelAggregateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.qb64)
    }
}

impl AsRef<[u8]> for KelAggregateId {
    fn as_ref(&self) -> &[u8] {
        self.qb64.as_bytes()
    }
}
