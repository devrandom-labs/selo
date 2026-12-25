//! Why a typed credential could not be minted or read.

use keri_codec::CodecError;
use selo_verify::CaveatDecodeError;

/// Why a typed credential could not be minted or read.
#[derive(Debug, thiserror::Error)]
pub enum SchemaCodecError {
    /// The upstream ACDC codec refused the credential.
    #[error("codec or builder failure: {0}")]
    Codec(#[source] CodecError),
    /// The credential is under another schema, or carries its schema inline.
    #[error("credential schema SAID mismatch")]
    WrongSchema,
    /// The attributes, the nonces that blind them, the registry or the rules section break the
    /// schema's rules.
    #[error("credential attributes, nonces, registry or rules are missing or malformed")]
    MalformedAttributes,
    /// The edges are absent where required, present where forbidden, or break the schema's
    /// rules.
    #[error("credential edges are missing or malformed")]
    MalformedEdges,
    /// The caveats of a capability grant cannot be read or minted.
    #[error("caveat decode failure: {0}")]
    Caveat(#[source] CaveatDecodeError),
}
