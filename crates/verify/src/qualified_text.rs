//! Conversion between qualified Base64 text and KERI identifiers.

use alloc::string::String;

use cesr::core::matter::Matter;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, MatterCode, VerKeyCode};
use keri_events::{BasicPrefix, Identifier, Said};

/// The one primitive `text` spells, or `None` if it is malformed or holds
/// characters beyond that primitive.
fn parse_exact(text: &str) -> Option<Matter<'_, MatterCode>> {
    MatterBuilder::new()
        .from_qualified_base64(text.as_bytes())
        .ok()
        .filter(|matter| matter.to_qb64().len() == text.len())
}

/// The KERI identifier `text` spells: a public key or a self-addressing digest.
pub(crate) fn parse_identifier(text: &str) -> Option<Identifier<'static>> {
    let matter = parse_exact(text)?;
    if let Ok(verkey) = matter.clone().narrow::<VerKeyCode>() {
        return Some(Identifier::Basic(BasicPrefix::from_matter(
            verkey.into_static(),
        )));
    }
    let digest = matter.narrow::<DigestCode>().ok()?;
    Some(Identifier::SelfAddressing(Said::from_matter(
        digest.into_static(),
    )))
}

/// The qualified Base64 text of `identifier`.
pub(crate) fn identifier_text(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}
