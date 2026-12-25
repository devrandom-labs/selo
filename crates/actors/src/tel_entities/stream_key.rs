//! How the keys of the registry's event streams hash, render and are stored.

/// Make `$key` a stream key that hashes, renders and is stored as its field `$text`.
macro_rules! keyed_by_text {
    ($key:ident, $text:ident) => {
        impl Hash for $key {
            fn hash<H: Hasher>(&self, state: &mut H) {
                self.$text.hash(state);
            }
        }

        impl fmt::Display for $key {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.$text)
            }
        }

        impl AsRef<[u8]> for $key {
            fn as_ref(&self) -> &[u8] {
                self.$text.as_bytes()
            }
        }
    };
}

pub(super) use keyed_by_text;
