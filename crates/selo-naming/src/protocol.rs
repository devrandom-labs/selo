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

const PROTOCOL_WORDS: &str = "unknown protocol: expected `http` or `tcp`";

impl Protocol {
    /// The lowercase protocol word emitted in key expressions.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tcp => "tcp",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Protocol {
    type Err = NamingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "http" => Ok(Self::Http),
            "tcp" => Ok(Self::Tcp),
            _ => Err(NamingError::InvalidProtocol(PROTOCOL_WORDS)),
        }
    }
}
