//! Writer for the canonical JSON objects handed to the upstream ACDC builder.

use alloc::string::String;

use crate::error::SchemaCodecError;
use crate::timestamp::require_timestamp;

/// One JSON object under construction. The schemas require every text and list to be
/// non-empty, so an empty one is refused here.
pub(crate) struct JsonObjectWriter {
    members: String,
}

impl JsonObjectWriter {
    pub(crate) const fn new() -> Self {
        Self {
            members: String::new(),
        }
    }

    /// Append `value`, which must be canonical JSON, under `key`.
    pub(crate) fn json(mut self, key: &str, value: &str) -> Self {
        self.push_key(key);
        self.members.push_str(value);
        self
    }

    /// Append `text` as a JSON string under `key`.
    pub(crate) fn text(mut self, key: &str, text: &str) -> Result<Self, SchemaCodecError> {
        self.push_key(key);
        push_text(&mut self.members, text)?;
        Ok(self)
    }

    /// Append `text`, which must be an RFC 3339 date and time, under `key`.
    pub(crate) fn timestamp(self, key: &str, text: &str) -> Result<Self, SchemaCodecError> {
        self.text(key, require_timestamp(text)?)
    }

    /// Append `texts` as a JSON array of strings under `key`.
    pub(crate) fn texts(mut self, key: &str, texts: &[String]) -> Result<Self, SchemaCodecError> {
        if texts.is_empty() {
            return Err(SchemaCodecError::MalformedAttributes);
        }
        self.push_key(key);
        for (position, text) in texts.iter().enumerate() {
            self.members.push(if position == 0 { '[' } else { ',' });
            push_text(&mut self.members, text)?;
        }
        self.members.push(']');
        Ok(self)
    }

    pub(crate) fn finish(mut self) -> String {
        self.members.insert(0, '{');
        self.members.push('}');
        self.members
    }

    /// Keys are fixed ASCII names that need no escaping.
    fn push_key(&mut self, key: &str) {
        if !self.members.is_empty() {
            self.members.push(',');
        }
        self.members.push('"');
        self.members.push_str(key);
        self.members.push_str("\":");
    }
}

/// The upstream scanner accepts one spelling per control character, which is the one
/// `serde_json` writes: the short form where JSON has one, lowercase `\u00xx` otherwise.
fn push_text(out: &mut String, text: &str) -> Result<(), SchemaCodecError> {
    if text.is_empty() {
        return Err(SchemaCodecError::MalformedAttributes);
    }
    let Ok(quoted) = serde_json::to_string(text) else {
        return Err(SchemaCodecError::MalformedAttributes);
    };
    out.push_str(&quoted);
    Ok(())
}
