//! Conversion between qualified Base64 text and KERI identifiers.

use alloc::string::String;

use cesr::core::matter::Matter;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, MatterCode, NoncerCode, VerKeyCode};
use cesr::core::primitives::Noncer;
use keri_events::{BasicPrefix, Identifier, Said};

/// The one primitive `text` spells, or `None` if it is malformed or holds characters beyond
/// that primitive.
fn parse_exact(text: &str) -> Option<Matter<'_, MatterCode>> {
    MatterBuilder::new()
        .from_qualified_base64(text.as_bytes())
        .ok()
        .filter(|matter| matter.to_qb64() == text)
}

/// The digest `text` spells.
pub(crate) fn parse_said(text: &str) -> Option<Said<'static>> {
    let digest = parse_exact(text)?.narrow::<DigestCode>().ok()?;
    Some(Said::from_matter(digest.into_static()))
}

/// The nonce `text` spells.
pub(crate) fn parse_noncer(text: &str) -> Option<Noncer<'static>> {
    let nonce = parse_exact(text)?.narrow::<NoncerCode>().ok()?;
    Some(nonce.into_static())
}

/// The KERI identifier `text` spells: a self-addressing digest or a public key.
pub(crate) fn parse_identifier(text: &str) -> Option<Identifier<'static>> {
    if let Some(said) = parse_said(text) {
        return Some(Identifier::SelfAddressing(said));
    }
    let key = parse_exact(text)?.narrow::<VerKeyCode>().ok()?;
    Some(Identifier::Basic(BasicPrefix::from_matter(
        key.into_static(),
    )))
}

/// The qualified Base64 text of `identifier`.
pub(crate) fn identifier_text(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}
