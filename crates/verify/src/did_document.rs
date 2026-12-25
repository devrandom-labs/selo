//! Conformance of a DID document and its metadata to the key state they claim to describe.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use keri::KeyState;
use keri_codec::{JsonLimits, JsonObjectView, JsonValueView, ThresholdCodec};
use keri_events::{SigningThreshold, ThresholdForm};

use crate::VerificationPolicy;
use crate::did_verification_method::render_verification_methods;
use crate::did_webs::{DidLifecycleStatus, DidWebsUri, DidWebsVerifyError};
use crate::stream_bounds::check_body_size;

/// Document members that give a verification method a purpose (DID Core §5.3).
const VERIFICATION_RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// What a document is judged against.
pub(crate) struct DocumentEvidence<'e> {
    pub(crate) did: &'e DidWebsUri,
    pub(crate) state: KeyState<'e>,
    pub(crate) lifecycle: DidLifecycleStatus,
    /// The aliases the identifier's controller designated.
    pub(crate) authorized_aliases: &'e [String],
}

/// Check `raw`, a DID document or a resolution result around one, against `evidence`.
pub(crate) fn check_document(
    policy: VerificationPolicy,
    evidence: &DocumentEvidence<'_>,
    raw: &[u8],
) -> Result<(), DidWebsVerifyError> {
    if check_body_size(policy, raw).is_err() {
        return Err(DidWebsVerifyError::MalformedDidJson);
    }
    let limits = policy.frame_limits().json;
    let Ok(served) = JsonObjectView::parse(raw, limits) else {
        return Err(DidWebsVerifyError::MalformedDidJson);
    };
    let document = match served.get("didDocument") {
        Some(document) => {
            check_metadata(&served, evidence)?;
            document
                .as_object()
                .ok_or(DidWebsVerifyError::MalformedDidJson)?
        }
        None => &served,
    };
    let id = document
        .get_str("id")
        .ok_or(DidWebsVerifyError::MalformedDidJson)?;
    require_match(id == evidence.did.as_str())?;
    check_controller(evidence.did, document)?;
    let methods = document
        .get_array("verificationMethod")
        .ok_or(DidWebsVerifyError::MalformedDidJson)?;
    check_verification_methods(evidence, methods, limits)?;
    check_relationships(evidence.did, document, methods)?;
    check_aliases(document, "alsoKnownAs", evidence.authorized_aliases)
}

fn require_match(matches: bool) -> Result<(), DidWebsVerifyError> {
    matches
        .then_some(())
        .ok_or(DidWebsVerifyError::DocumentStateMismatch)
}

/// Refuse a document that names another controller than the identifier itself. The log knows no
/// other, and DID Core §5.1.2 would let that one change the document.
fn check_controller(did: &DidWebsUri, document: &JsonObjectView) -> Result<(), DidWebsVerifyError> {
    let Some(claim) = document.get("controller") else {
        return Ok(());
    };
    if let Some(controller) = claim.as_str() {
        return require_match(controller == did.as_str());
    }
    let controllers = texts(claim)?;
    require_match(
        !controllers.is_empty()
            && controllers
                .iter()
                .all(|controller| *controller == did.as_str()),
    )
}

/// The members of `claim`, which must be an array of strings.
fn texts(claim: &JsonValueView) -> Result<Vec<&str>, DidWebsVerifyError> {
    claim
        .as_array()
        .and_then(|members| members.iter().map(JsonValueView::as_str).collect())
        .ok_or(DidWebsVerifyError::MalformedDidJson)
}

/// Require every alias that `holder` lists under `member` to be a designated one. It need not
/// list them all.
fn check_aliases(
    holder: &JsonObjectView,
    member: &str,
    authorized_aliases: &[String],
) -> Result<(), DidWebsVerifyError> {
    let Some(claim) = holder.get(member) else {
        return Ok(());
    };
    let authorized: BTreeSet<&str> = authorized_aliases.iter().map(String::as_str).collect();
    require_match(texts(claim)?.iter().all(|alias| authorized.contains(alias)))
}

/// Refuse a resolution result whose metadata contradict the log or the designated aliases.
/// Each member may be absent: `didding.py`, for one, never writes `deactivated`.
fn check_metadata(
    served: &JsonObjectView,
    evidence: &DocumentEvidence<'_>,
) -> Result<(), DidWebsVerifyError> {
    let Some(metadata) = served.get("didDocumentMetadata") else {
        return Ok(());
    };
    let metadata = metadata
        .as_object()
        .ok_or(DidWebsVerifyError::MalformedDidJson)?;
    if let Some(claim) = metadata.get("deactivated") {
        let deactivated = claim
            .as_bool()
            .ok_or(DidWebsVerifyError::MalformedDidJson)?;
        require_match(deactivated == (evidence.lifecycle == DidLifecycleStatus::Deactivated))?;
    }
    if let Some(claim) = metadata.get("versionId") {
        let version = claim.as_str().ok_or(DidWebsVerifyError::MalformedDidJson)?;
        require_match(version == format!("{}", evidence.state.sn().value()))?;
    }
    if let Some(claim) = metadata.get("canonicalId") {
        let canonical = claim.as_str().ok_or(DidWebsVerifyError::MalformedDidJson)?;
        require_match(
            evidence
                .authorized_aliases
                .iter()
                .any(|alias| alias == canonical),
        )?;
    }
    if let Some(claim) = metadata.get("keriThreshold") {
        check_threshold(claim, evidence.state.threshold())?;
    }
    check_aliases(metadata, "equivalentId", evidence.authorized_aliases)
}

/// Require `claim` to state `threshold` in one of the forms a key event's `kt` may take.
///
/// Both sides are compared as the codec writes them, since it has one spelling for equal
/// weights such as `2/2` and `1`.
fn check_threshold(
    claim: &JsonValueView,
    threshold: &SigningThreshold,
) -> Result<(), DidWebsVerifyError> {
    let claimed = threshold_wire(claim)?;
    let canonical = |threshold: &SigningThreshold| {
        ThresholdCodec::encode_signing(threshold, ThresholdForm::HexString).ok()
    };
    let claimed = ThresholdCodec::decode_signing(claimed.as_bytes())
        .ok()
        .and_then(|threshold| canonical(&threshold));
    require_match(claimed.is_some() && claimed == canonical(threshold))
}

/// Canonical JSON of a threshold claim. The text is limited to what a threshold may hold, none
/// of which JSON escapes.
fn threshold_wire(claim: &JsonValueView) -> Result<String, DidWebsVerifyError> {
    if let Some(text) = claim.as_str() {
        let plain = text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'/');
        return require_match(plain).map(|()| format!(r#""{text}""#));
    }
    if let Some(count) = claim.as_u64() {
        return Ok(format!("{count}"));
    }
    let members = claim
        .as_array()
        .ok_or(DidWebsVerifyError::MalformedDidJson)?
        .iter()
        .map(threshold_wire)
        .collect::<Result<Vec<String>, _>>()?;
    Ok(format!("[{}]", members.join(",")))
}

/// Require exactly the methods the key state gives rise to, in any order. A deactivated
/// identifier may also list none.
fn check_verification_methods(
    evidence: &DocumentEvidence<'_>,
    methods: &[JsonValueView],
    limits: JsonLimits,
) -> Result<(), DidWebsVerifyError> {
    if methods.is_empty() && evidence.lifecycle == DidLifecycleStatus::Deactivated {
        return Ok(());
    }
    let mut unmatched =
        expected_methods(evidence, limits).ok_or(DidWebsVerifyError::DocumentStateMismatch)?;
    for method in methods {
        let method = method
            .as_object()
            .ok_or(DidWebsVerifyError::MalformedDidJson)?;
        let position = unmatched
            .iter()
            .position(|expected| expected == method)
            .ok_or(DidWebsVerifyError::DocumentStateMismatch)?;
        unmatched.swap_remove(position);
    }
    require_match(unmatched.is_empty())
}

/// Require every verification relationship to refer to a listed method. A method embedded
/// there instead would add a key the log does not know.
fn check_relationships(
    did: &DidWebsUri,
    document: &JsonObjectView,
    methods: &[JsonValueView],
) -> Result<(), DidWebsVerifyError> {
    let listed: Vec<&str> = methods
        .iter()
        .filter_map(|method| method.as_object()?.get_str("id"))
        .collect();
    VERIFICATION_RELATIONSHIPS
        .iter()
        .filter_map(|name| document.get(name))
        .try_for_each(|relationship| {
            relationship
                .as_array()
                .ok_or(DidWebsVerifyError::MalformedDidJson)?
                .iter()
                .all(|reference| {
                    reference
                        .as_str()
                        .map(|text| text.strip_prefix(did.as_str()).unwrap_or(text))
                        .is_some_and(|fragment| listed.contains(&fragment))
                })
                .then_some(())
                .ok_or(DidWebsVerifyError::DocumentStateMismatch)
        })
}

/// The verification methods of the key state, or `None` if one of its keys or its threshold
/// has no form a document can state.
fn expected_methods(
    evidence: &DocumentEvidence<'_>,
    limits: JsonLimits,
) -> Option<Vec<JsonObjectView>> {
    render_verification_methods(evidence.did, &evidence.state)
        .ok()?
        .iter()
        .map(|method| JsonObjectView::parse(method.as_bytes(), limits).ok())
        .collect()
}
