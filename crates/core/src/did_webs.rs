//! Derives the files that publish an identifier as a `did:webs` DID: `did.json` and
//! `keri.cesr`, in the form `GLEIF-IT/did-webs-resolver` writes.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cesr::crypto::JwkError;
use keri::KeyState;
use keri_codec::{EventMessageError, ThresholdCodec};
use keri_events::{SigningThreshold, ThresholdForm};
use selo_verify::{
    DidLifecycleStatus, DidWebsUri, DidWebsVerifyError, VerificationMethodError,
    VerificationPolicy, VerifiedKel, Verifier, VerifyError, render_verification_methods,
};

use crate::identifiers::identifier_qb64;

/// A service to list in the DID document.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DidServiceEndpoint {
    /// Fragment that names the service within the document, without `#`.
    pub id_fragment: String,
    /// Kind of service.
    pub service_type: String,
    /// URL of the service.
    pub service_endpoint: String,
}

/// Facts about a DID document that the document does not state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DidDocumentMetadata {
    /// Sequence number of the event the document was derived from, in decimal.
    pub version_id: String,
    /// Whether the identifier is still controlled by keys.
    pub lifecycle: DidLifecycleStatus,
    /// Other `did:webs` DIDs of the identifier.
    pub equivalent_id: Vec<String>,
    /// Signing threshold as the JSON text of a key event's `kt` member.
    pub keri_threshold: String,
}

/// Files to publish, and the metadata of the document among them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DerivedDidWebsArtifacts {
    /// DID document.
    pub did_json: Vec<u8>,
    /// DID resolution result that holds the document and its metadata.
    pub resolution_envelope_json: Vec<u8>,
    /// Key events, registry events and credentials that prove the document.
    pub keri_cesr: Vec<u8>,
    /// Metadata of the document.
    pub metadata: DidDocumentMetadata,
}

/// Why no document could be derived.
#[derive(Debug, thiserror::Error)]
pub enum DidWebsDeriveError {
    /// The log belongs to another identifier than the DID names.
    #[error("AID of verified KEL does not match did:webs terminal AID")]
    AidMismatch,
    /// No standing credential of the identifier lists the DID as an alias.
    #[error("missing or revoked DesignatedAliases ACDC authorizing this did:webs URI")]
    MissingOrRevokedDesignatedAliases,
    /// A signing key has no JWK form.
    #[error("verifying key algorithm cannot be represented as a W3C JWK (`SLH-DSA`): {0}")]
    UnsupportedJwkAlgorithm(#[source] JwkError),
    /// The threshold needs more than the one list of weights a document can state.
    #[error("multi-clause weighted signing threshold cannot be projected to ConditionalProof2022")]
    MultiClauseWeightedThresholdUnsupported,
    /// A service has a malformed or repeated fragment, or a malformed type or URL.
    #[error("invalid service endpoint fragment or URL")]
    InvalidServiceEndpoint,
    /// The frames do not prove the document.
    #[error("stream verification failed: {0}")]
    Verify(#[source] DidWebsVerifyError),
}

/// Derive the published files of `did_uri` from the log and credentials that prove it.
///
/// `keri_cesr_frames` hold the log, the identifier's designated aliases credential and the
/// registry events of that credential. `delegator_kel` is the log of the identifier's
/// delegator, if it has one. The result has passed [`Verifier::verify_did_webs_bundle`] under
/// the standard policy.
///
/// # Errors
/// Returns [`DidWebsDeriveError`] if the log belongs to another identifier, its keys or
/// threshold have no DID document form, a service is malformed, or the frames do not
/// authorize the DID or end at another event than `verified_kel`.
pub fn derive_did_webs_artifacts(
    did_uri: &DidWebsUri,
    verified_kel: &VerifiedKel,
    keri_cesr_frames: &[&[u8]],
    services: &[DidServiceEndpoint],
    delegator_kel: Option<&VerifiedKel>,
) -> Result<DerivedDidWebsArtifacts, DidWebsDeriveError> {
    let state = verified_kel.state();
    if state.prefix() != did_uri.aid() {
        return Err(DidWebsDeriveError::AidMismatch);
    }
    let lifecycle = DidLifecycleStatus::from_key_state(&state);
    let document = DocumentParts {
        did: did_uri.as_str(),
        methods: match lifecycle {
            DidLifecycleStatus::Active => {
                render_verification_methods(did_uri, &state).map_err(unpublishable_state)?
            }
            DidLifecycleStatus::Deactivated => Vec::new(),
        },
        services: service_entries(did_uri, &state, services)?,
    };
    let verify = |did_json: &[u8]| {
        Verifier::new(VerificationPolicy::standard())
            .verify_did_webs_bundle(did_uri, did_json, keri_cesr_frames, delegator_kel)
            .map_err(refused_bundle)
    };

    // The aliases to publish are those the verifier finds authorized.
    let proven = verify(document.render(&[]).as_bytes())?;
    let version_sn = state.sn().value();
    if proven.version_sn != version_sn {
        return Err(DidWebsDeriveError::Verify(
            DidWebsVerifyError::DocumentStateMismatch,
        ));
    }
    let aliases = proven.authorized_aliases;
    if !aliases.iter().all(|alias| has_uri_syntax(alias)) {
        return Err(DidWebsDeriveError::Verify(
            DidWebsVerifyError::MalformedDidJson,
        ));
    }
    let metadata = DidDocumentMetadata {
        version_id: format!("{version_sn}"),
        lifecycle,
        equivalent_id: aliases
            .iter()
            .filter(|alias| alias.starts_with("did:webs:") && *alias != did_uri.as_str())
            .cloned()
            .collect(),
        keri_threshold: threshold_json(state.threshold())?,
    };
    let did_json = document.render(&aliases);
    let resolution_envelope_json = render_envelope(&did_json, &metadata);
    verify(resolution_envelope_json.as_bytes())?;
    Ok(DerivedDidWebsArtifacts {
        did_json: did_json.into_bytes(),
        resolution_envelope_json: resolution_envelope_json.into_bytes(),
        keri_cesr: keri_cesr_frames.concat(),
        metadata,
    })
}

fn refused_bundle(refusal: DidWebsVerifyError) -> DidWebsDeriveError {
    match refusal {
        DidWebsVerifyError::AidMismatch => DidWebsDeriveError::AidMismatch,
        DidWebsVerifyError::MissingOrRevokedDesignatedAliases => {
            DidWebsDeriveError::MissingOrRevokedDesignatedAliases
        }
        other => DidWebsDeriveError::Verify(other),
    }
}

fn unpublishable_state(refusal: VerificationMethodError) -> DidWebsDeriveError {
    match refusal {
        VerificationMethodError::UnsupportedJwkAlgorithm(source) => {
            DidWebsDeriveError::UnsupportedJwkAlgorithm(source)
        }
        VerificationMethodError::UnsupportedWeightedThreshold => {
            DidWebsDeriveError::MultiClauseWeightedThresholdUnsupported
        }
    }
}

fn threshold_json(threshold: &SigningThreshold) -> Result<String, DidWebsDeriveError> {
    let json = ThresholdCodec::encode_signing(threshold, ThresholdForm::HexString)
        .map_err(|source| VerifyError::EventWire(EventMessageError::Body(source)))
        .map_err(DidWebsVerifyError::KeriStream)
        .map_err(DidWebsDeriveError::Verify)?;
    let Ok(text) = String::from_utf8(json) else {
        return Err(DidWebsDeriveError::Verify(
            DidWebsVerifyError::MalformedDidJson,
        ));
    };
    Ok(text)
}

/// Everything in a DID document but its aliases. Members of `methods` and `services` are
/// rendered JSON objects.
struct DocumentParts<'a> {
    did: &'a str,
    methods: Vec<String>,
    services: Vec<String>,
}

impl DocumentParts<'_> {
    fn render(&self, aliases: &[String]) -> String {
        format!(
            r#"{{"id":"{}","verificationMethod":[{}],"service":[{}],"alsoKnownAs":{}}}"#,
            self.did,
            self.methods.join(","),
            self.services.join(","),
            string_array(aliases),
        )
    }
}

fn render_envelope(did_json: &str, metadata: &DidDocumentMetadata) -> String {
    let deactivated = match metadata.lifecycle {
        DidLifecycleStatus::Active => "false",
        DidLifecycleStatus::Deactivated => "true",
    };
    format!(
        r#"{{"didDocument":{did_json},"didResolutionMetadata":{{"contentType":"application/did+json"}},"didDocumentMetadata":{{"versionId":"{}","equivalentId":{},"deactivated":{deactivated},"keriThreshold":{}}}}}"#,
        metadata.version_id,
        string_array(&metadata.equivalent_id),
        metadata.keri_threshold,
    )
}

/// Render `texts`, none of which holds a character JSON escapes.
fn string_array(texts: &[String]) -> String {
    let quoted: Vec<String> = texts.iter().map(|text| format!(r#""{text}""#)).collect();
    format!("[{}]", quoted.join(","))
}

fn key_ids(state: &KeyState<'_>) -> Vec<String> {
    state.keys().iter().map(|key| key.to_qb64()).collect()
}

fn service_entries(
    did: &DidWebsUri,
    state: &KeyState<'_>,
    services: &[DidServiceEndpoint],
) -> Result<Vec<String>, DidWebsDeriveError> {
    let mut taken = key_ids(state);
    taken.push(identifier_qb64(did.aid()));
    services
        .iter()
        .map(|service| {
            let fragment = &service.id_fragment;
            let well_formed = has_uri_characters(fragment)
                && !fragment.contains(['#', '[', ']'])
                && has_uri_characters(&service.service_type)
                && has_url_syntax(&service.service_endpoint);
            if !well_formed || taken.contains(fragment) {
                return Err(DidWebsDeriveError::InvalidServiceEndpoint);
            }
            taken.push(fragment.clone());
            Ok(format!(
                r##"{{"id":"#{fragment}","type":"{}","serviceEndpoint":"{}"}}"##,
                service.service_type, service.service_endpoint,
            ))
        })
        .collect()
}

/// Whether `text` is a URI with an authority (RFC 3986 §3).
fn has_url_syntax(text: &str) -> bool {
    has_uri_syntax(text)
        && text
            .split_once("://")
            .is_some_and(|(_, rest)| !rest.starts_with(['/', '?', '#']) && !rest.is_empty())
}

/// Whether `text` is a scheme followed by URI characters (RFC 3986 §3.1).
fn has_uri_syntax(text: &str) -> bool {
    has_uri_characters(text)
        && text.split_once(':').is_some_and(|(scheme, rest)| {
            !rest.is_empty()
                && scheme.starts_with(|first: char| first.is_ascii_alphabetic())
                && scheme
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
        })
}

/// Whether `text` consists of one or more characters a URI may hold (RFC 3986 §2). None of
/// them needs escaping in JSON.
fn has_uri_characters(text: &str) -> bool {
    let mut octets = text.split('%');
    let plain = |part: &str| {
        part.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&byte))
    };
    !text.is_empty()
        && octets.next().is_some_and(plain)
        && octets.all(|part| {
            part.split_at_checked(2).is_some_and(|(digits, rest)| {
                digits.bytes().all(|digit| digit.is_ascii_hexdigit()) && plain(rest)
            })
        })
}
