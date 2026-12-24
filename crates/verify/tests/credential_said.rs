//! ACDC most-compact SAID verification across full, compact, and selective
//! disclosure.
//!
//! `corpus/acdc/keripy_compact_said.json` holds keripy `SerderACDC(makify=True)`
//! messages with nested `a`, `e`, and `r` sections: each expanded message, its
//! most compact rendering, its SAID, and every section's SAID.

use std::sync::LazyLock;

use keri_codec::error::{CodecError, CompactSaidError, DeserializeError, SaidError};
use keri_codec::{JsonLimits, MostCompactForm};
use selo_verify::{VerificationPolicy, Verifier, VerifyError};
use serde_json::Value;

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

static KERIPY: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("corpus/acdc/keripy_compact_said.json"))
        .unwrap_or(Value::Null)
});

const DUMMY_SAID: &str = "############################################";

fn vector(name: &str, field: &str) -> Result<&'static str, Box<dyn std::error::Error>> {
    KERIPY
        .pointer(&format!("/acdcs/{name}/{field}"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("keripy vector {name} has no {field}").into())
}

fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

/// The object that starts at `opening` in `json`, through its matching brace.
fn object_at(json: &str, opening: usize) -> Result<&str, Box<dyn std::error::Error>> {
    let mut depth = 0_usize;
    for (offset, byte) in json.bytes().enumerate().skip(opening) {
        match byte {
            b'{' => depth = depth.checked_add(1).ok_or("nesting overflow")?,
            b'}' => {
                depth = depth.checked_sub(1).ok_or("unbalanced object")?;
                if depth == 0 {
                    return json
                        .get(opening..=offset)
                        .ok_or_else(|| "object bounds".into());
                }
            }
            _ => {}
        }
    }
    Err("object never closes".into())
}

/// `message` with its size and SAID recomputed after an edit.
fn resaidified(message: &str, said: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (head, sized) = message.split_once("JSON").ok_or("no version string")?;
    let tail = sized.get(4..).ok_or("short version string")?;
    let mut raw = format!("{head}JSONAAAA{tail}")
        .replacen(
            &format!("\"d\":\"{said}\""),
            &format!("\"d\":\"{DUMMY_SAID}\""),
            1,
        )
        .into_bytes();
    MostCompactForm::saidify_acdc(&mut raw, JsonLimits::new(1024, 32))?;
    Ok(raw)
}

/// The compact `nested_sections` credential with only its attribute section
/// disclosed: `a` expanded, `s`, `e`, and `r` left as their SAIDs.
fn attributes_only_disclosure() -> Result<String, Box<dyn std::error::Error>> {
    let expanded = vector("nested_sections", "expanded")?;
    let compact = vector("nested_sections", "compact")?;
    let attribute_said = vector("nested_sections", "sections/a")?;
    // keripy leaves the SAID of an expanded block empty; the schema section
    // also has an `a` member, which does not open with a `d`.
    let opening = expanded
        .find("\"a\":{\"d\":\"\"")
        .and_then(|label| label.checked_add(4))
        .ok_or("expanded message has no attribute section")?;
    let attributes = object_at(expanded, opening)?;
    Ok(compact.replacen(
        &format!("\"a\":\"{attribute_said}\""),
        &format!("\"a\":{attributes}"),
        1,
    ))
}

fn compact_rejection(
    outcome: Result<MostCompactForm, VerifyError>,
) -> Result<CompactSaidError, Box<dyn std::error::Error>> {
    let Err(VerifyError::CredentialWire(source)) = outcome else {
        return Err(format!("expected a credential rejection, got {outcome:?}").into());
    };
    match *source {
        CodecError::Compact(rejection) => Ok(rejection),
        other => Err(format!("expected a compact SAID rejection, got {other:?}").into()),
    }
}

#[test]
fn keripy_expanded_and_compact_disclosures_verify_to_one_said() -> TestOutcome {
    for name in ["nested_sections", "deep_edges", "section_without_said"] {
        let said = vector(name, "said")?;
        let compact = vector(name, "compact")?;
        for disclosure in [vector(name, "expanded")?, compact] {
            let form = verifier().verify_acdc_said(disclosure.as_bytes())?;
            assert_eq!(
                form.said().map(|d| d.to_qb64()).as_deref(),
                Some(said),
                "{name}"
            );
            assert_eq!(form.as_bytes(), compact.as_bytes(), "{name}");
        }
    }
    Ok(())
}

#[test]
fn selective_disclosure_of_one_section_keeps_the_credential_said() -> TestOutcome {
    let said = vector("nested_sections", "said")?;
    let disclosure = resaidified(&attributes_only_disclosure()?, said)?;
    assert!(disclosure.len() > vector("nested_sections", "compact")?.len());
    assert!(disclosure.len() < vector("nested_sections", "expanded")?.len());

    let form = verifier().verify_acdc_said(&disclosure)?;

    assert_eq!(form.said().map(|d| d.to_qb64()).as_deref(), Some(said));
    assert_eq!(
        form.as_bytes(),
        vector("nested_sections", "compact")?.as_bytes()
    );
    Ok(())
}

#[test]
fn tampered_attribute_inside_a_selective_disclosure_is_rejected() -> TestOutcome {
    let said = vector("nested_sections", "said")?;
    let disclosure = String::from_utf8(resaidified(&attributes_only_disclosure()?, said)?)?;
    let tampered = disclosure.replacen("\"city\":\"goa\"", "\"city\":\"gob\"", 1);
    assert_ne!(tampered, disclosure);

    let outcome = verifier().verify_acdc_said(tampered.as_bytes());

    let Err(VerifyError::CredentialWire(source)) = outcome else {
        return Err(format!("a tampered disclosure verified: {outcome:?}").into());
    };
    assert!(
        matches!(
            &*source,
            CodecError::Said(SaidError::SaidMismatch { expected, computed })
                if expected == said && computed != said
        ),
        "{source:?}"
    );
    Ok(())
}

#[test]
fn disclosed_block_claiming_a_sibling_blocks_said_is_rejected() -> TestOutcome {
    let said = vector("nested_sections", "said")?;
    let sibling = "ECK0MnEeiPYaaGy42Ih54nAmMaL7azJWpGlqmsqCLnzT";
    let swapped = vector("nested_sections", "expanded")?.replacen(
        "\"addr\":{\"d\":\"\"",
        &format!("\"addr\":{{\"d\":\"{sibling}\""),
        1,
    );

    let rejection = compact_rejection(verifier().verify_acdc_said(&resaidified(&swapped, said)?))?;

    let CompactSaidError::NestedSaidMismatch {
        path,
        claimed,
        computed,
    } = rejection
    else {
        return Err(format!("expected a nested SAID mismatch, got {rejection:?}").into());
    };
    assert_eq!(path, ".a.addr");
    assert_eq!(claimed, sibling);
    assert_eq!(computed, "ENxBK7e0yGjpLVhXrZWVHzha6RUbAnqqMyerJb_pM8fx");
    Ok(())
}

#[test]
fn stale_nested_said_that_keripy_tolerates_is_rejected() -> TestOutcome {
    let rejection = compact_rejection(
        verifier().verify_acdc_said(vector("preset_code", "expanded")?.as_bytes()),
    )?;

    let CompactSaidError::NestedSaidMismatch {
        path,
        claimed,
        computed,
    } = rejection
    else {
        return Err(format!("expected a nested SAID mismatch, got {rejection:?}").into());
    };
    assert_eq!(path, ".a.blob");
    assert_eq!(claimed, "FLOnCEjGoK758x13NQlFvQVwCs2xTU5yuZPw6nQgv3v8");
    assert_eq!(computed, "FFfnS240y2_YWKA1EUlYz1IxKPLfAPF55GHruj7WB_SJ");
    Ok(())
}

#[test]
fn empty_or_oversized_credential_is_refused_before_parsing() -> TestOutcome {
    let compact = vector("nested_sections", "compact")?;

    let empty = verifier().verify_acdc_said(&[]);
    assert!(matches!(empty, Err(VerifyError::FrameSize)), "{empty:?}");

    let mut tight = VerificationPolicy::standard().frame_limits();
    tight.work.max_body_bytes = u32::try_from(compact.len())? - 1;
    let bounded = Verifier::new(VerificationPolicy::standard().with_frame_limits(tight));
    let oversized = bounded.verify_acdc_said(compact.as_bytes());
    assert!(
        matches!(oversized, Err(VerifyError::FrameSize)),
        "{oversized:?}"
    );

    tight.work.max_body_bytes = u32::try_from(compact.len())?;
    let exact = Verifier::new(VerificationPolicy::standard().with_frame_limits(tight));
    assert_eq!(
        exact.verify_acdc_said(compact.as_bytes())?.as_bytes(),
        compact.as_bytes()
    );
    Ok(())
}

#[test]
fn bytes_after_the_credential_are_rejected() -> TestOutcome {
    let expanded = vector("nested_sections", "expanded")?;
    let mut trailing = expanded.as_bytes().to_vec();
    trailing.extend_from_slice(b"{}");

    let outcome = verifier().verify_acdc_said(&trailing);

    assert!(
        matches!(
            &outcome,
            Err(VerifyError::CredentialWire(source))
                if matches!(
                    **source,
                    CodecError::Deserialize(DeserializeError::NonCanonical {
                        offset,
                        expected: "end of input",
                        found: Some(b'{'),
                    }) if offset == expanded.len()
                )
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn credential_nested_deeper_than_the_policy_allows_is_rejected() -> TestOutcome {
    let expanded = vector("deep_edges", "expanded")?;
    let with_depth = |max_depth: usize| {
        let mut limits = VerificationPolicy::standard().frame_limits();
        limits.json = JsonLimits::new(1024, max_depth);
        Verifier::new(VerificationPolicy::standard().with_frame_limits(limits))
    };

    assert_eq!(
        with_depth(6)
            .verify_acdc_said(expanded.as_bytes())?
            .said()
            .map(|said| said.to_qb64())
            .as_deref(),
        Some(vector("deep_edges", "said")?)
    );

    let too_deep = with_depth(5).verify_acdc_said(expanded.as_bytes());
    assert!(
        matches!(
            &too_deep,
            Err(VerifyError::CredentialWire(source))
                if matches!(
                    **source,
                    CodecError::Deserialize(DeserializeError::JsonDepthLimit {
                        offset: 855,
                        limit: 5
                    })
                )
        ),
        "{too_deep:?}"
    );
    Ok(())
}
