//! The closed protocol-vocabulary enum.

use std::fmt;
use std::str::FromStr;

use crate::error::NamingError;

/// Transport protocol qualifying an agent-plane resource. Closed vocabulary
/// (spec §4; membership is §10 OQ1): adding a variant is a semver-minor
/// change — there is deliberately no `#[non_exhaustive]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Protocol {
    /// Hypertext Transfer Protocol.
    Http,
    /// Raw TCP.
    Tcp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("Protocol::fmt")
    }
}

impl FromStr for Protocol {
    type Err = NamingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let _ = s;
        todo!("Protocol::from_str")
    }
}
