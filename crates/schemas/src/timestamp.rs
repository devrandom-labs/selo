//! The one form of date and time a typed credential may state.

use selo_verify::UtcTimestamp;

use crate::error::SchemaCodecError;

/// Refuse a validity window that ends no later than it begins.
pub(crate) fn require_window(from: &str, until: &str) -> Result<(), SchemaCodecError> {
    let (Ok(from), Ok(until)) = (UtcTimestamp::parse(from), UtcTimestamp::parse(until)) else {
        return Err(SchemaCodecError::MalformedAttributes);
    };
    if from < until {
        Ok(())
    } else {
        Err(SchemaCodecError::MalformedAttributes)
    }
}

/// Accept `text` if it is an RFC 3339 `date-time`.
pub(crate) fn require_timestamp(text: &str) -> Result<&str, SchemaCodecError> {
    let Ok(_instant) = UtcTimestamp::parse(text) else {
        return Err(SchemaCodecError::MalformedAttributes);
    };
    Ok(text)
}
