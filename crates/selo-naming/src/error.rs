//! The naming error vocabulary: one variant per failure domain.

/// Errors surfaced at the crate boundary. One variant = one failure domain;
/// payloads are precise static messages describing the broken rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NamingError {
    /// An AID chunk failed the shape grammar `^[A-Za-z0-9_-]{44}$`.
    #[error("invalid AID: {0}")]
    InvalidAid(&'static str),

    /// A SAID chunk failed the shape grammar `^[A-Za-z0-9_-]{44}$`.
    #[error("invalid SAID: {0}")]
    InvalidSaid(&'static str),

    /// A qualifier chunk is not a known protocol word (`http` | `tcp`).
    #[error("invalid protocol: {0}")]
    InvalidProtocol(&'static str),

    /// A kind chunk is not a known kind word.
    #[error("invalid resource kind: {0}")]
    InvalidKind(&'static str),

    /// The input is not a key this crate could have produced: wrong
    /// structure, chunk arity, plane, or forbidden characters.
    #[error("non-canonical key expression: {0}")]
    NonCanonical(&'static str),
}
