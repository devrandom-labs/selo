//! The verification methods a key state gives a did:webs document, in the form
//! `GLEIF-IT/did-webs-resolver` writes (`didding.py`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::num::NonZeroU64;

use cesr::crypto::{JwkError, PublicJwk};
use keri::KeyState;
use keri_events::{SigningThreshold, VerifyingKey, Weight};

use crate::did_webs::DidWebsUri;
use crate::qualified_text::identifier_text;

/// Why a key state has no verification methods to publish.
#[derive(Debug, thiserror::Error)]
pub enum VerificationMethodError {
    /// A signing key has no JWK form.
    #[error("verifying key has no JWK form: {0}")]
    UnsupportedJwkAlgorithm(#[source] JwkError),
    /// The threshold is not one list of weights, one per key, that scale to whole numbers.
    #[error("weighted signing threshold cannot be stated as one ConditionalProof2022")]
    UnsupportedWeightedThreshold,
}

/// Render the members of `verificationMethod` that `state` gives rise to for `did`, each as a
/// JSON object: one `JsonWebKey` per signing key in signing order, and then a
/// `ConditionalProof2022` if more than one key has to sign.
///
/// # Errors
/// Returns [`VerificationMethodError`] if a key or the threshold has no form a document can
/// state.
pub fn render_verification_methods(
    did: &DidWebsUri,
    state: &KeyState<'_>,
) -> Result<Vec<String>, VerificationMethodError> {
    let key_ids: Vec<String> = state.keys().iter().map(|key| key.to_qb64()).collect();
    let mut methods = state
        .keys()
        .iter()
        .zip(&key_ids)
        .map(|(key, key_id)| key_method(did, key, key_id))
        .collect::<Result<Vec<String>, _>>()?;
    if let Some(conditions) = threshold_conditions(state.threshold(), &key_ids)? {
        methods.push(format!(
            r##"{{"id":"#{}","type":"ConditionalProof2022","controller":"{}",{conditions}}}"##,
            identifier_text(did.aid()),
            did.as_str(),
        ));
    }
    Ok(methods)
}

fn key_method(
    did: &DidWebsUri,
    key: &VerifyingKey<'_>,
    key_id: &str,
) -> Result<String, VerificationMethodError> {
    let jwk = PublicJwk::from_verfer(key.as_matter())
        .map_err(VerificationMethodError::UnsupportedJwkAlgorithm)?
        .to_canonical_json();
    let members = jwk.trim_start_matches('{').trim_end_matches('}');
    Ok(format!(
        r##"{{"id":"#{key_id}","type":"JsonWebKey","controller":"{}","publicKeyJwk":{{{members},"kid":"{key_id}"}}}}"##,
        did.as_str(),
    ))
}

/// The members of a conditional proof that state how many keys must sign, or `None` if one
/// key is enough.
fn threshold_conditions(
    threshold: &SigningThreshold,
    key_ids: &[String],
) -> Result<Option<String>, VerificationMethodError> {
    match threshold {
        SigningThreshold::Simple(required) if *required <= 1 => Ok(None),
        SigningThreshold::Simple(required) => {
            let conditions: Vec<String> = key_ids
                .iter()
                .map(|key_id| format!(r##""#{key_id}""##))
                .collect();
            Ok(Some(format!(
                r#""threshold":{required},"conditionThreshold":[{}]"#,
                conditions.join(",")
            )))
        }
        SigningThreshold::Weighted(weighted) => {
            let mut clauses = weighted.clauses();
            match (clauses.next(), clauses.next()) {
                (Some(clause), None) => weighted_conditions(clause, key_ids),
                // Every clause must be met, and the proof can state only one.
                _ => None,
            }
            .map(Some)
            .ok_or(VerificationMethodError::UnsupportedWeightedThreshold)
        }
    }
}

/// Scale the weights by the least common multiple of their denominators, which then is the
/// threshold.
fn weighted_conditions(clause: &[Weight], key_ids: &[String]) -> Option<String> {
    if clause.len() != key_ids.len() {
        return None;
    }
    let scale = clause.iter().try_fold(NonZeroU64::MIN, |scale, weight| {
        least_common_multiple(scale, weight.denominator())
    })?;
    let conditions = clause
        .iter()
        .zip(key_ids)
        .map(|(weight, key_id)| {
            let weight = scale
                .get()
                .checked_div(weight.denominator().get())
                .and_then(|factor| weight.numerator().checked_mul(factor))?;
            Some(format!(
                r##"{{"condition":"#{key_id}","weight":{weight}}}"##
            ))
        })
        .collect::<Option<Vec<String>>>()?;
    Some(format!(
        r#""threshold":{scale},"conditionWeightedThreshold":[{}]"#,
        conditions.join(",")
    ))
}

fn least_common_multiple(left: NonZeroU64, right: NonZeroU64) -> Option<NonZeroU64> {
    left.get()
        .checked_div(greatest_common_divisor(left, right).get())
        .and_then(|cofactor| cofactor.checked_mul(right.get()))
        .and_then(NonZeroU64::new)
}

fn greatest_common_divisor(left: NonZeroU64, right: NonZeroU64) -> NonZeroU64 {
    let (mut divisor, mut remainder) = (left, right.get());
    while let Some(next) = NonZeroU64::new(remainder) {
        remainder = divisor.get() % next;
        divisor = next;
    }
    divisor
}
