//! Wave S4-A Red-Team adversarial integration suite for `selo-schemas`:
//! - 14-schema 1-to-1 bijection, re-exported GLEIF/Selo constants, and SAID integrity
//!   across `#![no_std]` [`SaidPinnedSchema`] and `feature = "jsonschema"` [`VerifiedSchema`]
//! - Real Draft-07 JSON Schema acceptance and non-tautological adversarial instance
//!   rejection across GLEIF vLEI, `ToIP` `DesignatedAliases`, and Selo enterprise schemas
//! - Typed domain ACDC codecs (`build_acdc` <-> `from_acdc` round-trips and fail-closed
//!   adversarial rejections).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::error::Error;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode, VerKeyCode};
use cesr::core::primitives::Noncer;
#[cfg(feature = "jsonschema")]
use keri_codec::VerifiedSchema;
use keri_codec::{
    AcdcBuilder, AcdcDisclosure, CredentialSchema, Deserialize, EdgeOperator, EdgeRule, JsonLimits,
    JsonObjectView, SadCodes, SaidPinnedSchema, SchemaDisclosure, SchemaError, SectionDisclosure,
    Serialize, SerializedAcdc,
};
use keri_events::acdc::{Acdc, AcdcAttributes, AcdcField, AcdcFields, SadBlock};
use keri_events::{BasicPrefix, Identifier, Said, SaidUrnError};
use selo_schemas::{
    AcdcMintOptions, ClientTokenBindingPolicy, DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID,
    DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID, DesignatedAliasesVisibility, GLEIF_ECR_AUTH_SCHEMA_SAID,
    GLEIF_ECR_SCHEMA_SAID, GLEIF_EXTERNAL_ROOT_AID, GLEIF_INTERNAL_ROOT_AID,
    GLEIF_IXBRL_ATTESTATION_SCHEMA_SAID, GLEIF_LEGAL_ENTITY_SCHEMA_SAID,
    GLEIF_OOR_AUTH_SCHEMA_SAID, GLEIF_OOR_SCHEMA_SAID, GLEIF_QVI_SCHEMA_SAID, GleifSchemaKind,
    OrgRoleKind, SELO_CAPABILITY_GRANT_SCHEMA_SAID, SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID,
    SELO_OAUTH_CLIENT_SCHEMA_SAID, SELO_ORG_ROLE_SCHEMA_SAID, SELO_ORGANIZATION_SCHEMA_SAID,
    SchemaCatalog, SchemaCodecError, SeloCapabilityGrantAcdc, SeloDesignatedAliasesAcdc,
    SeloIdpBridgeAttestationAcdc, SeloOAuthClientAcdc, SeloOrgRoleAcdc, SeloOrganizationAcdc,
    SeloSchemaKind, StandardSchema,
};
use selo_verify::{
    AudienceScope, AudienceSet, CaveatCore, CaveatDecodeError, CaveatSet, CeilingSet,
    NumericCeiling, OpBitmask, PrefixSet, ResourcePrefix, ResourceScope,
};
use serde_json::Value;

type TestOutcome = Result<(), Box<dyn Error>>;

const TEST_JSON_LIMITS: JsonLimits = JsonLimits::new(2_048, 64);
const SAMPLE_ISSUED_AT: &str = "2026-01-15T12:00:00Z";
const SAMPLE_VERIFIED_AT: &str = "2026-01-15T11:55:00Z";
const SAMPLE_EXPIRES_AT: &str = "2026-01-16T12:00:00Z";
#[cfg(feature = "jsonschema")]
const SAMPLE_LEI: &str = "254900OPPU84GM83MG36";

#[cfg(feature = "jsonschema")]
const VLEI_TWO_CLAUSE_RULES_JSON: &str = r#"{"usageDisclaimer":{"l":"Usage of a valid, unexpired, and non-revoked vLEI Credential, as defined in the associated Ecosystem Governance Framework, does not assert that the Legal Entity is trustworthy, honest, reputable in its business dealings, safe to do business with, or compliant with any laws or that an implied or expressly intended purpose will be fulfilled."},"issuanceDisclaimer":{"l":"All information in a valid, unexpired, and non-revoked vLEI Credential, as defined in the associated Ecosystem Governance Framework, is accurate as of the date the validation process was complete. The vLEI Credential has been issued to the legal entity or person named in the vLEI Credential as the subject; and the qualified vLEI Issuer exercised reasonable care to perform the validation process set forth in the vLEI Ecosystem Governance Framework."}}"#;

#[cfg(feature = "jsonschema")]
const VLEI_ECR_RULES_JSON: &str = r#"{"usageDisclaimer":{"l":"Usage of a valid, unexpired, and non-revoked vLEI Credential, as defined in the associated Ecosystem Governance Framework, does not assert that the Legal Entity is trustworthy, honest, reputable in its business dealings, safe to do business with, or compliant with any laws or that an implied or expressly intended purpose will be fulfilled."},"issuanceDisclaimer":{"l":"All information in a valid, unexpired, and non-revoked vLEI Credential, as defined in the associated Ecosystem Governance Framework, is accurate as of the date the validation process was complete. The vLEI Credential has been issued to the legal entity or person named in the vLEI Credential as the subject; and the qualified vLEI Issuer exercised reasonable care to perform the validation process set forth in the vLEI Ecosystem Governance Framework."},"privacyDisclaimer":{"l":"It is the sole responsibility of Holders as Issuees of an ECR vLEI Credential to present that Credential in a privacy-preserving manner using the mechanisms provided in the Issuance and Presentation Exchange (IPEX) protocol specification and the Authentic Chained Data Container (ACDC) specification. https://github.com/WebOfTrust/IETF-IPEX and https://github.com/trustoverip/tswg-acdc-specification."}}"#;

#[cfg(feature = "jsonschema")]
const VLEI_ECR_AUTH_RULES_JSON: &str = r#"{"usageDisclaimer":{"l":"Usage of a valid, unexpired, and non-revoked vLEI Credential, as defined in the associated Ecosystem Governance Framework, does not assert that the Legal Entity is trustworthy, honest, reputable in its business dealings, safe to do business with, or compliant with any laws or that an implied or expressly intended purpose will be fulfilled."},"issuanceDisclaimer":{"l":"All information in a valid, unexpired, and non-revoked vLEI Credential, as defined in the associated Ecosystem Governance Framework, is accurate as of the date the validation process was complete. The vLEI Credential has been issued to the legal entity or person named in the vLEI Credential as the subject; and the qualified vLEI Issuer exercised reasonable care to perform the validation process set forth in the vLEI Ecosystem Governance Framework."},"privacyDisclaimer":{"l":"Privacy Considerations are applicable to QVI ECR AUTH vLEI Credentials.  It is the sole responsibility of QVIs as Issuees of QVI ECR AUTH vLEI Credentials to present these Credentials in a privacy-preserving manner using the mechanisms provided in the Issuance and Presentation Exchange (IPEX) protocol specification and the Authentic Chained Data Container (ACDC) specification.  https://github.com/WebOfTrust/IETF-IPEX and https://github.com/trustoverip/tswg-acdc-specification."}}"#;

const DESIGNATED_ALIASES_PUBLIC_RULES_JSON: &str = r#"{"aliasDesignation":{"l":"The issuer of this ACDC designates the identifiers in the ids field as the only allowed namespaced aliases of the issuer's AID."},"usageDisclaimer":{"l":"This attestation only asserts designated aliases of the controller of the AID, that the AID controlled namespaced alias has been designated by the controller. It does not assert that the controller of this AID has control over the infrastructure or anything else related to the namespace other than the included AID."},"issuanceDisclaimer":{"l":"All information in a valid and non-revoked alias designation assertion is accurate as of the date specified."},"termsOfUse":{"l":"Designated aliases of the AID must only be used in a manner consistent with the expressed intent of the AID controller."}}"#;

const DESIGNATED_ALIASES_PRIVATE_RULES_JSON: &str = r#"{"aliasDesignation":{"l":"The issuer of this ACDC designates the identifiers in the ids field as the only allowed namespaced aliases of the issuer's AID."},"usageDisclaimer":{"l":"This attestation only asserts designated aliases of the controller of the AID, that the AID controlled namespaced alias has been designated by the controller. It does not assert that the controller of this AID has control over the infrastructure or anything else related to the namespace other than the included AID."},"issuanceDisclaimer":{"l":"All information in a valid and non-revoked alias designation assertion is accurate as of the date specified."},"privacyDisclaimer":{"l":"This assertioin has been blinded with the UUID field, making this exchange of designated aliases private. Therefore, the assertion should be used in a privacy-preserving manner and the information should not be shared with any other party."},"termsOfUse":{"l":"Designated aliases of the AID must only be used in a manner consistent with the expressed intent of the AID controller."}}"#;

struct ExpectedCatalogSchema {
    schema: StandardSchema,
    reexported_constant: &'static str,
    literal_said: &'static str,
}

const EXPECTED_FOURTEEN_SCHEMAS: [ExpectedCatalogSchema; 14] = [
    ExpectedCatalogSchema {
        schema: StandardSchema::Gleif(GleifSchemaKind::QualifiedVleiIssuer),
        reexported_constant: GLEIF_QVI_SCHEMA_SAID,
        literal_said: "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Gleif(GleifSchemaKind::LegalEntity),
        reexported_constant: GLEIF_LEGAL_ENTITY_SCHEMA_SAID,
        literal_said: "ENPXp1vQzRF6JwIuS-mp2U8Uf1MoADoP_GqQ62VsDZWY",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Gleif(GleifSchemaKind::OorAuthorization),
        reexported_constant: GLEIF_OOR_AUTH_SCHEMA_SAID,
        literal_said: "EKA57bKBKxr_kN7iN5i7lMUxpMG-s19dRcmov1iDxz-E",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Gleif(GleifSchemaKind::OfficialOrganizationalRole),
        reexported_constant: GLEIF_OOR_SCHEMA_SAID,
        literal_said: "EBNaNu-M9P5cgrnfl2Fvymy4E_jvxxyjb70PRtiANlJy",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Gleif(GleifSchemaKind::EcrAuthorization),
        reexported_constant: GLEIF_ECR_AUTH_SCHEMA_SAID,
        literal_said: "EH6ekLjSr8V32WyFbGe1zXjTzFs9PkTYmupJ9H65O14g",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Gleif(GleifSchemaKind::EngagementContextRole),
        reexported_constant: GLEIF_ECR_SCHEMA_SAID,
        literal_said: "EEy9PkikFcANV1l7EHukCeXqrzT1hNZjGlUk7wuMO5jw",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Gleif(GleifSchemaKind::VerifiableIxbrlReportAttestation),
        reexported_constant: GLEIF_IXBRL_ATTESTATION_SCHEMA_SAID,
        literal_said: "EMhvwOlyEJ9kN4PrwCpr9Jsv7TxPhiYveZ0oP3lJzdEi",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Gleif(GleifSchemaKind::DesignatedAliasesPublic),
        reexported_constant: DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID,
        literal_said: "EN6Oh5XSD5_q2Hgu-aqpdfbVepdpYpFlgz6zvJL5b_r5",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Gleif(GleifSchemaKind::DesignatedAliasesPrivate),
        reexported_constant: DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID,
        literal_said: "EDthuv3Zf67Y_Ly_wpVm8TUKaoVKxXUKCyAI9VeofR7X",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Selo(SeloSchemaKind::Organization),
        reexported_constant: SELO_ORGANIZATION_SCHEMA_SAID,
        literal_said: "EG1pNEy1o_dK7AC8jToeXrCOoJlgR8W9YlXEmEuwHs8b",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Selo(SeloSchemaKind::OrgRole),
        reexported_constant: SELO_ORG_ROLE_SCHEMA_SAID,
        literal_said: "EBku9ZoG9th8Sby4RDeNNGvHwMrISsNSd6QWs4uEoyDB",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Selo(SeloSchemaKind::CapabilityGrant),
        reexported_constant: SELO_CAPABILITY_GRANT_SCHEMA_SAID,
        literal_said: "EGSxJP2ePCZZX-JGi7wpW1nP0C3rrWR-CVvUfR3_QaG2",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Selo(SeloSchemaKind::OAuthClient),
        reexported_constant: SELO_OAUTH_CLIENT_SCHEMA_SAID,
        literal_said: "EIO0tt9VOT318vYWaDcDvrAy9zm6QENXsD8v5unj0B25",
    },
    ExpectedCatalogSchema {
        schema: StandardSchema::Selo(SeloSchemaKind::IdpBridgeAttestation),
        reexported_constant: SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID,
        literal_said: "EBGXW7Fx9UCZBfIU_JEIQjFJlWEFMIukg-2NPV1jW11y",
    },
];

fn parse_said(qb64: &str) -> Result<Said<'static>, SaidUrnError> {
    Said::from_urn(&format!("urn:said:{qb64}"))
}

fn sample_said(seed: u8) -> Result<Said<'static>, Box<dyn Error>> {
    let matter = MatterBuilder::new()
        .with_code(DigestCode::Blake3_256)
        .with_raw(Cow::<[u8]>::Owned(vec![seed; 32]))?
        .build()?;
    Ok(Said::from_matter(matter))
}

fn sample_self_addressing_aid(seed: u8) -> Result<Identifier<'static>, Box<dyn Error>> {
    Ok(Identifier::SelfAddressing(sample_said(seed)?))
}

fn sample_basic_aid(seed: u8) -> Result<Identifier<'static>, Box<dyn Error>> {
    let matter = MatterBuilder::new()
        .with_code(VerKeyCode::Ed25519)
        .with_raw(Cow::<[u8]>::Owned(vec![seed; 32]))?
        .build()?;
    Ok(Identifier::Basic(BasicPrefix::from_matter(matter)))
}

fn sample_nonce(seed: u8) -> Result<Noncer<'static>, Box<dyn Error>> {
    let matter = MatterBuilder::new()
        .with_code(NoncerCode::Salt128)
        .with_raw(Cow::<[u8]>::Owned(vec![seed; 16]))?
        .build()?;
    Ok(matter)
}

fn mint_options_with_disclosure(
    seed: u8,
    disclosure: AcdcDisclosure,
) -> Result<AcdcMintOptions, Box<dyn Error>> {
    Ok(AcdcMintOptions {
        issuer: sample_self_addressing_aid(seed)?,
        registry_said: sample_said(seed.wrapping_add(0x40))?,
        top_nonce: None,
        subject_nonce: None,
        disclosure,
    })
}

fn default_mint_options(seed: u8) -> Result<AcdcMintOptions, Box<dyn Error>> {
    mint_options_with_disclosure(seed, AcdcDisclosure::Full)
}

fn decode_acdc(serialized: &SerializedAcdc) -> Result<Acdc<'static>, keri_codec::CodecError> {
    Acdc::deserialize(serialized.as_bytes(), TEST_JSON_LIMITS)
}

fn multi_dimension_caveats() -> Result<CaveatSet, Box<dyn Error>> {
    let aud_alpha = sample_self_addressing_aid(0x81)?;
    let aud_beta = sample_basic_aid(0x82)?;
    let audiences = AudienceScope::Restricted {
        allowed: AudienceSet::from_identifiers([aud_beta, aud_alpha.clone(), aud_alpha]),
    };
    let resources = ResourceScope::Prefixes {
        allowed: PrefixSet::from_prefixes([
            ResourcePrefix::parse("/org/acme/repos")?,
            ResourcePrefix::parse("/org/acme/repos/selo")?,
            ResourcePrefix::parse("/org/acme/secrets")?,
        ]),
    };
    let ceilings = CeilingSet::try_from_ceilings([
        NumericCeiling::from_name("usd_cents", 25_000)?,
        NumericCeiling::from_name("api_rpm", 600)?,
    ])?;
    let core = CaveatCore {
        allowed_ops: OpBitmask::new(0b0101_1011),
        not_before_unix_s: 1_750_000_000,
        expires_at_unix_s: 1_750_086_400,
        remaining_delegation_depth: 3,
    };
    let caveats = CaveatSet::new(audiences, resources, ceilings, core);
    caveats.validate_for_mint()?;
    Ok(caveats)
}

#[cfg(feature = "jsonschema")]
fn assert_json_schema_accepts(
    schema: StandardSchema,
    credential: &SerializedAcdc,
) -> Result<Acdc<'static>, Box<dyn Error>> {
    let pinned = schema.pinned_schema()?;
    let pinned_acdc = pinned.validate_credential_with_disclosure(
        credential.as_bytes(),
        SchemaDisclosure::Graduated,
        TEST_JSON_LIMITS,
    )?;
    let verified: VerifiedSchema = schema.verified_schema()?;
    let verified_acdc = verified.validate_credential_with_disclosure(
        credential.as_bytes(),
        SchemaDisclosure::Graduated,
        TEST_JSON_LIMITS,
    )?;
    assert_eq!(pinned_acdc, verified_acdc);
    assert_eq!(verified_acdc.said(), credential.said());
    Ok(verified_acdc)
}

/// Prove `credential` is canonically serialized with valid outer and nested SAIDs
/// matching `schema` ([`SaidPinnedSchema`] accepts), yet fails [`VerifiedSchema`]'s
/// Draft-07 JSON Schema validation with [`SchemaError::InvalidCredential`].
#[cfg(feature = "jsonschema")]
fn assert_json_schema_rejects_well_formed_acdc(
    schema: StandardSchema,
    credential: &SerializedAcdc,
    context: &str,
) -> TestOutcome {
    let pinned = schema.pinned_schema()?;
    let pinned_result = pinned.validate_credential_with_disclosure(
        credential.as_bytes(),
        SchemaDisclosure::Graduated,
        TEST_JSON_LIMITS,
    );
    assert!(
        pinned_result.is_ok(),
        "{context}: expected well-formed SAID-valid ACDC before JSON Schema check, got {pinned_result:?}"
    );

    let verified = schema.verified_schema()?;
    let verified_result = verified.validate_credential_with_disclosure(
        credential.as_bytes(),
        SchemaDisclosure::Graduated,
        TEST_JSON_LIMITS,
    );
    assert!(
        matches!(verified_result, Err(SchemaError::InvalidCredential(_))),
        "{context}: expected SchemaError::InvalidCredential, got {verified_result:?}"
    );
    Ok(())
}

// ============================================================================
// 1. 14-Schema 1-to-1 Bijection & SAID Integrity (`#![no_std]` + `jsonschema`)
// ============================================================================

fn assert_expected_catalog_entry(slot: StandardSchema, expected: &ExpectedCatalogSchema) {
    assert_eq!(slot, expected.schema);
    assert_eq!(expected.reexported_constant, expected.literal_said);
    assert_eq!(slot.said_str(), expected.literal_said);
    assert_eq!(SchemaCatalog::by_said(slot.said_str()), Some(slot));
}

#[test]
fn schema_catalog_enforces_exact_fourteen_schema_bijection_and_constants() {
    assert_eq!(
        GLEIF_INTERNAL_ROOT_AID,
        "EDP1vHcw_wc4M__Fj53-cJaBnZZASd-aMTaSyWEQ-PC2"
    );
    assert_eq!(
        GLEIF_EXTERNAL_ROOT_AID,
        "EINmHd5g7iV-UldkkkKyBIH052bIyxZNBn9pq-zNrYoS"
    );
    assert_ne!(GLEIF_INTERNAL_ROOT_AID, GLEIF_EXTERNAL_ROOT_AID);

    assert_eq!(StandardSchema::ALL.len(), 14);
    assert_eq!(SchemaCatalog::all().len(), 14);
    assert_eq!(SchemaCatalog::all(), &StandardSchema::ALL);

    let mut distinct_saids = BTreeSet::new();
    let mut distinct_variants = BTreeSet::new();

    for (slot, expected) in SchemaCatalog::all().iter().zip(&EXPECTED_FOURTEEN_SCHEMAS) {
        assert_expected_catalog_entry(*slot, expected);
        assert!(distinct_saids.insert(slot.said_str()));
        assert!(distinct_variants.insert(*slot));
    }

    assert_eq!(distinct_saids.len(), 14);
    assert_eq!(distinct_variants.len(), 14);
}

#[test]
fn schema_catalog_by_said_rejects_unknown_empty_root_and_forged_saids() -> TestOutcome {
    let forged = sample_said(0xFE)?.to_qb64();
    let padded_qvi = format!(" {GLEIF_QVI_SCHEMA_SAID}");
    let trailing_qvi = format!("{GLEIF_QVI_SCHEMA_SAID} ");
    let truncated_qvi = &GLEIF_QVI_SCHEMA_SAID[..43];
    let lowercased_qvi = GLEIF_QVI_SCHEMA_SAID.to_ascii_lowercase();

    for rejected in [
        "",
        "E",
        "not-a-valid-cesr-said",
        GLEIF_INTERNAL_ROOT_AID,
        GLEIF_EXTERNAL_ROOT_AID,
        forged.as_str(),
        padded_qvi.as_str(),
        trailing_qvi.as_str(),
        truncated_qvi,
        lowercased_qvi.as_str(),
    ] {
        assert_eq!(
            SchemaCatalog::by_said(rejected),
            None,
            "by_said unexpectedly matched {rejected:?}"
        );
    }
    Ok(())
}

#[test]
fn all_fourteen_schemas_verify_canonical_json_bytes_and_said_pinned_schema() -> TestOutcome {
    let schema_limits = JsonLimits::new(8_192, 64);

    for schema in SchemaCatalog::all() {
        let raw = schema.canonical_json_bytes();
        assert_ne!(raw, b"".as_slice());

        let header_view = JsonObjectView::parse(raw, schema_limits)?;
        assert_eq!(header_view.get_str("$id"), Some(schema.said_str()));

        let pinned = schema.pinned_schema()?;
        assert_eq!(pinned.said().to_qb64(), schema.said_str());
        assert_eq!(CredentialSchema::said(&pinned).to_qb64(), schema.said_str());

        let repinned = SaidPinnedSchema::from_schema_bytes(raw, schema_limits)?;
        assert_eq!(repinned, pinned);
    }

    let qvi_pinned = StandardSchema::Gleif(GleifSchemaKind::QualifiedVleiIssuer).pinned_schema()?;
    let wrong_schema_acdc = AcdcBuilder::with_schema_said(
        sample_self_addressing_aid(0x10)?,
        parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?,
    )
    .registry(sample_said(0x20)?)
    .build()?;
    let mismatch = qvi_pinned.validate_credential_with_disclosure(
        wrong_schema_acdc.as_bytes(),
        SchemaDisclosure::Graduated,
        TEST_JSON_LIMITS,
    );
    assert!(matches!(
        mismatch,
        Err(SchemaError::CredentialSchemaMismatch)
    ));
    Ok(())
}

#[cfg(feature = "jsonschema")]
#[test]
fn all_fourteen_schemas_compile_verified_json_schemas_with_matching_saids() -> TestOutcome {
    let schema_limits = JsonLimits::new(8_192, 64);

    for schema in SchemaCatalog::all() {
        let verified = schema.verified_schema()?;
        assert_eq!(verified.said().to_qb64(), schema.said_str());
        assert_eq!(
            CredentialSchema::said(&verified).to_qb64(),
            schema.said_str()
        );

        let recompiled = VerifiedSchema::from_bytes(schema.canonical_json_bytes(), schema_limits)?;
        assert_eq!(recompiled.said(), verified.said());
    }
    Ok(())
}

// ============================================================================
// 2. Adversarial Instance Validation Against Real JSON Schemas (`jsonschema`)
// ============================================================================

#[cfg(feature = "jsonschema")]
#[test]
fn gleif_qvi_schema_accepts_valid_and_rejects_injected_edges_or_missing_lei() -> TestOutcome {
    let gleif_root = Identifier::SelfAddressing(parse_said(GLEIF_EXTERNAL_ROOT_AID)?);
    let qvi_aid = sample_self_addressing_aid(0x11)?;
    let registry = sample_said(0x21)?;

    let valid_qvi = AcdcBuilder::with_schema_said(
        gleif_root.clone(),
        parse_said(GLEIF_QVI_SCHEMA_SAID)?,
    )
    .registry(registry.clone())
    .targeted_attributes(
        qvi_aid.clone(),
        Some(r#"{"dt":"2026-01-15T12:00:00Z","LEI":"254900OPPU84GM83MG36","gracePeriod":90}"#),
    )?
    .rules_json(VLEI_TWO_CLAUSE_RULES_JSON)?
    .build()?;
    assert_json_schema_accepts(
        StandardSchema::Gleif(GleifSchemaKind::QualifiedVleiIssuer),
        &valid_qvi,
    )?;

    // Critical adversarial vector: injecting an illegal `"e"` edges block into QVI (`EBfdlu...`).
    let qvi_with_illegal_edge =
        AcdcBuilder::with_schema_said(gleif_root.clone(), parse_said(GLEIF_QVI_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(
                qvi_aid.clone(),
                Some(r#"{"dt":"2026-01-15T12:00:00Z","LEI":"254900OPPU84GM83MG36"}"#),
            )?
            .edges(
                None,
                &[EdgeRule::new("le", sample_said(0x99)?)
                    .with_schema(parse_said(GLEIF_LEGAL_ENTITY_SCHEMA_SAID)?)],
            )?
            .rules_json(VLEI_TWO_CLAUSE_RULES_JSON)?
            .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Gleif(GleifSchemaKind::QualifiedVleiIssuer),
        &qvi_with_illegal_edge,
        "QVI with injected `e` block",
    )?;

    let qvi_missing_lei =
        AcdcBuilder::with_schema_said(gleif_root, parse_said(GLEIF_QVI_SCHEMA_SAID)?)
            .registry(registry)
            .targeted_attributes(qvi_aid, Some(r#"{"dt":"2026-01-15T12:00:00Z"}"#))?
            .rules_json(VLEI_TWO_CLAUSE_RULES_JSON)?
            .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Gleif(GleifSchemaKind::QualifiedVleiIssuer),
        &qvi_missing_lei,
        "QVI missing required LEI",
    )?;
    Ok(())
}

#[cfg(feature = "jsonschema")]
#[test]
fn gleif_legal_entity_schema_accepts_valid_and_rejects_missing_lei_or_extra_props() -> TestOutcome {
    let qvi_aid = sample_self_addressing_aid(0x11)?;
    let le_aid = sample_self_addressing_aid(0x12)?;
    let registry = sample_said(0x21)?;
    let qvi_cred_said = sample_said(0x30)?;

    let valid_le =
        AcdcBuilder::with_schema_said(qvi_aid.clone(), parse_said(GLEIF_LEGAL_ENTITY_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(
                le_aid.clone(),
                Some(r#"{"dt":"2026-01-15T12:00:00Z","LEI":"254900OPPU84GM83MG36"}"#),
            )?
            .edges(
                None,
                &[EdgeRule::new("qvi", qvi_cred_said.clone())
                    .with_schema(parse_said(GLEIF_QVI_SCHEMA_SAID)?)],
            )?
            .rules_json(VLEI_TWO_CLAUSE_RULES_JSON)?
            .build()?;
    assert_json_schema_accepts(
        StandardSchema::Gleif(GleifSchemaKind::LegalEntity),
        &valid_le,
    )?;

    let le_missing_lei =
        AcdcBuilder::with_schema_said(qvi_aid.clone(), parse_said(GLEIF_LEGAL_ENTITY_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(le_aid.clone(), Some(r#"{"dt":"2026-01-15T12:00:00Z"}"#))?
            .edges(
                None,
                &[EdgeRule::new("qvi", qvi_cred_said.clone())
                    .with_schema(parse_said(GLEIF_QVI_SCHEMA_SAID)?)],
            )?
            .rules_json(VLEI_TWO_CLAUSE_RULES_JSON)?
            .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Gleif(GleifSchemaKind::LegalEntity),
        &le_missing_lei,
        "LegalEntity missing required LEI",
    )?;

    let le_undeclared_prop = AcdcBuilder::with_schema_said(
        qvi_aid,
        parse_said(GLEIF_LEGAL_ENTITY_SCHEMA_SAID)?,
    )
    .registry(registry)
    .targeted_attributes(
        le_aid,
        Some(r#"{"dt":"2026-01-15T12:00:00Z","LEI":"254900OPPU84GM83MG36","rogueField":"x"}"#),
    )?
    .edges(
        None,
        &[EdgeRule::new("qvi", qvi_cred_said).with_schema(parse_said(GLEIF_QVI_SCHEMA_SAID)?)],
    )?
    .rules_json(VLEI_TWO_CLAUSE_RULES_JSON)?
    .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Gleif(GleifSchemaKind::LegalEntity),
        &le_undeclared_prop,
        "LegalEntity carrying undeclared additionalProperties",
    )?;
    Ok(())
}

#[cfg(feature = "jsonschema")]
#[test]
fn gleif_oor_and_oor_auth_schemas_enforce_official_role_and_auth_edge_const() -> TestOutcome {
    let qvi_aid = sample_self_addressing_aid(0x13)?;
    let le_aid = sample_self_addressing_aid(0x14)?;
    let person_aid = sample_self_addressing_aid(0x15)?;
    let registry = sample_said(0x22)?;
    let le_cred_said = sample_said(0x31)?;

    let oor_auth_attrs = format!(
        r#"{{"dt":"{SAMPLE_ISSUED_AT}","AID":"{}","LEI":"{SAMPLE_LEI}","personLegalName":"Grace Hopper","officialRole":"Chief Cryptographer"}}"#,
        person_aid
            .as_saider()
            .ok_or("expected self-addressing person AID")?
            .to_qb64()
    );
    let valid_oor_auth =
        AcdcBuilder::with_schema_said(le_aid, parse_said(GLEIF_OOR_AUTH_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(qvi_aid.clone(), Some(&oor_auth_attrs))?
            .edges(
                None,
                &[EdgeRule::new("le", le_cred_said)
                    .with_schema(parse_said(GLEIF_LEGAL_ENTITY_SCHEMA_SAID)?)],
            )?
            .rules_json(VLEI_TWO_CLAUSE_RULES_JSON)?
            .build()?;
    assert_json_schema_accepts(
        StandardSchema::Gleif(GleifSchemaKind::OorAuthorization),
        &valid_oor_auth,
    )?;

    let valid_oor =
        AcdcBuilder::with_schema_said(qvi_aid.clone(), parse_said(GLEIF_OOR_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(
                person_aid.clone(),
                Some(
                    r#"{"dt":"2026-01-15T12:00:00Z","LEI":"254900OPPU84GM83MG36","personLegalName":"Grace Hopper","officialRole":"Chief Cryptographer"}"#,
                ),
            )?
            .edges(
                None,
                &[EdgeRule::new("auth", valid_oor_auth.said().clone())
                    .with_schema(parse_said(GLEIF_OOR_AUTH_SCHEMA_SAID)?)
                    .with_operator(EdgeOperator::I2I)],
            )?
            .rules_json(VLEI_TWO_CLAUSE_RULES_JSON)?
            .build()?;
    assert_json_schema_accepts(
        StandardSchema::Gleif(GleifSchemaKind::OfficialOrganizationalRole),
        &valid_oor,
    )?;

    let oor_missing_role =
        AcdcBuilder::with_schema_said(qvi_aid, parse_said(GLEIF_OOR_SCHEMA_SAID)?)
            .registry(registry)
            .targeted_attributes(
                person_aid,
                Some(
                    r#"{"dt":"2026-01-15T12:00:00Z","LEI":"254900OPPU84GM83MG36","personLegalName":"Grace Hopper"}"#,
                ),
            )?
            .edges(
                None,
                &[EdgeRule::new("auth", valid_oor_auth.said().clone())
                    .with_schema(parse_said(GLEIF_OOR_AUTH_SCHEMA_SAID)?)
                    .with_operator(EdgeOperator::I2I)],
            )?
            .rules_json(VLEI_TWO_CLAUSE_RULES_JSON)?
            .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Gleif(GleifSchemaKind::OfficialOrganizationalRole),
        &oor_missing_role,
        "OOR missing required officialRole",
    )?;
    Ok(())
}

#[cfg(feature = "jsonschema")]
#[test]
fn gleif_ecr_and_ecr_auth_schemas_enforce_required_top_nonce_and_role_fields() -> TestOutcome {
    let qvi_aid = sample_self_addressing_aid(0x13)?;
    let le_aid = sample_self_addressing_aid(0x14)?;
    let person_aid = sample_self_addressing_aid(0x15)?;
    let registry = sample_said(0x22)?;
    let le_cred_said = sample_said(0x31)?;

    let ecr_auth_attrs = format!(
        r#"{{"dt":"{SAMPLE_ISSUED_AT}","AID":"{}","LEI":"{SAMPLE_LEI}","personLegalName":"Ada Lovelace","engagementContextRole":"Head of Standards"}}"#,
        person_aid
            .as_saider()
            .ok_or("expected self-addressing person AID")?
            .to_qb64()
    );
    let valid_ecr_auth =
        AcdcBuilder::with_schema_said(le_aid, parse_said(GLEIF_ECR_AUTH_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(qvi_aid.clone(), Some(&ecr_auth_attrs))?
            .edges(
                None,
                &[EdgeRule::new("le", le_cred_said)
                    .with_schema(parse_said(GLEIF_LEGAL_ENTITY_SCHEMA_SAID)?)],
            )?
            .rules_json(VLEI_ECR_AUTH_RULES_JSON)?
            .build()?;
    assert_json_schema_accepts(
        StandardSchema::Gleif(GleifSchemaKind::EcrAuthorization),
        &valid_ecr_auth,
    )?;

    let valid_ecr =
        AcdcBuilder::with_schema_said(qvi_aid.clone(), parse_said(GLEIF_ECR_SCHEMA_SAID)?)
            .nonce(sample_nonce(0x41)?)
            .subject_nonce(sample_nonce(0x42)?)
            .registry(registry.clone())
            .targeted_attributes(
                person_aid.clone(),
                Some(
                    r#"{"dt":"2026-01-15T12:00:00Z","LEI":"254900OPPU84GM83MG36","personLegalName":"Ada Lovelace","engagementContextRole":"Head of Standards"}"#,
                ),
            )?
            .edges(
                None,
                &[EdgeRule::new("auth", valid_ecr_auth.said().clone())
                    .with_schema(parse_said(GLEIF_ECR_AUTH_SCHEMA_SAID)?)
                    .with_operator(EdgeOperator::I2I)],
            )?
            .rules_json(VLEI_ECR_RULES_JSON)?
            .build()?;
    assert_json_schema_accepts(
        StandardSchema::Gleif(GleifSchemaKind::EngagementContextRole),
        &valid_ecr,
    )?;

    let ecr_missing_top_nonce =
        AcdcBuilder::with_schema_said(qvi_aid, parse_said(GLEIF_ECR_SCHEMA_SAID)?)
            .registry(registry)
            .targeted_attributes(
                person_aid,
                Some(
                    r#"{"dt":"2026-01-15T12:00:00Z","LEI":"254900OPPU84GM83MG36","personLegalName":"Ada Lovelace","engagementContextRole":"Head of Standards"}"#,
                ),
            )?
            .edges(
                None,
                &[EdgeRule::new("auth", valid_ecr_auth.said().clone())
                    .with_schema(parse_said(GLEIF_ECR_AUTH_SCHEMA_SAID)?)
                    .with_operator(EdgeOperator::I2I)],
            )?
            .rules_json(VLEI_ECR_RULES_JSON)?
            .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Gleif(GleifSchemaKind::EngagementContextRole),
        &ecr_missing_top_nonce,
        "ECR missing required top-level `u` nonce",
    )?;
    Ok(())
}

#[cfg(feature = "jsonschema")]
#[test]
fn gleif_designated_aliases_and_ixbrl_schemas_accept_valid_and_reject_violations() -> TestOutcome {
    let controller = sample_self_addressing_aid(0x16)?;
    let registry = sample_said(0x23)?;

    let valid_public_aliases = AcdcBuilder::with_schema_said(
        controller.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(registry.clone())
    .untargeted_attributes(
        r#"{"dt":"2026-01-15T12:00:00Z","ids":["did:webs:example.com:identity:EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"]}"#,
    )?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    assert_json_schema_accepts(
        StandardSchema::Gleif(GleifSchemaKind::DesignatedAliasesPublic),
        &valid_public_aliases,
    )?;

    let public_aliases_with_illegal_nonce = AcdcBuilder::with_schema_said(
        controller.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .nonce(sample_nonce(0x43)?)
    .registry(registry.clone())
    .untargeted_attributes(r#"{"dt":"2026-01-15T12:00:00Z","ids":[]}"#)?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Gleif(GleifSchemaKind::DesignatedAliasesPublic),
        &public_aliases_with_illegal_nonce,
        "DesignatedAliasesPublic carrying forbidden top-level `u`",
    )?;

    let valid_private_aliases = AcdcBuilder::with_schema_said(
        controller.clone(),
        parse_said(DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID)?,
    )
    .nonce(sample_nonce(0x44)?)
    .subject_nonce(sample_nonce(0x45)?)
    .registry(registry.clone())
    .untargeted_attributes(
        r#"{"dt":"2026-01-15T12:00:00Z","ids":["did:webs:private.example.com:vault:EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"]}"#,
    )?
    .rules_json(DESIGNATED_ALIASES_PRIVATE_RULES_JSON)?
    .build()?;
    assert_json_schema_accepts(
        StandardSchema::Gleif(GleifSchemaKind::DesignatedAliasesPrivate),
        &valid_private_aliases,
    )?;

    let private_aliases_missing_ids = AcdcBuilder::with_schema_said(
        controller.clone(),
        parse_said(DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID)?,
    )
    .registry(registry.clone())
    .untargeted_attributes(r#"{"dt":"2026-01-15T12:00:00Z"}"#)?
    .rules_json(DESIGNATED_ALIASES_PRIVATE_RULES_JSON)?
    .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Gleif(GleifSchemaKind::DesignatedAliasesPrivate),
        &private_aliases_missing_ids,
        "DesignatedAliasesPrivate missing required `ids`",
    )?;

    let valid_ixbrl = AcdcBuilder::with_schema_said(
        controller,
        parse_said(GLEIF_IXBRL_ATTESTATION_SCHEMA_SAID)?,
    )
    .registry(registry)
    .untargeted_attributes(
        r#"{"dt":"2026-01-15T12:00:00Z","rd":"EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao","f":[{"i":"el-1","t":"ifrs-full:Revenue","d":"ENPXp1vQzRF6JwIuS-mp2U8Uf1MoADoP_GqQ62VsDZWY","v":"4200000","c":"ctx-2025","e":"iso4217:EUR","p":"2025-01-01/2025-12-31"}]}"#,
    )?
    .edges(
        None,
        &[EdgeRule::new("oor", sample_said(0x55)?)
            .with_schema(parse_said(GLEIF_OOR_SCHEMA_SAID)?)],
    )?
    .build()?;
    assert_json_schema_accepts(
        StandardSchema::Gleif(GleifSchemaKind::VerifiableIxbrlReportAttestation),
        &valid_ixbrl,
    )?;
    Ok(())
}

#[cfg(feature = "jsonschema")]
#[test]
fn selo_organization_and_org_role_schemas_accept_valid_and_reject_adversarial_instances()
-> TestOutcome {
    let issuer = sample_self_addressing_aid(0x17)?;
    let subject = sample_self_addressing_aid(0x18)?;
    let registry = sample_said(0x24)?;

    let valid_org = AcdcBuilder::with_schema_said(
        issuer.clone(),
        parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?,
    )
    .registry(registry.clone())
    .targeted_attributes(
        subject.clone(),
        Some(
            r#"{"dt":"2026-01-15T12:00:00Z","org_slug":"devrandom","display_name":"DevRandom Labs","primary_domain":"devrandom.co"}"#,
        ),
    )?
    .build()?;
    assert_json_schema_accepts(
        StandardSchema::Selo(SeloSchemaKind::Organization),
        &valid_org,
    )?;

    let org_empty_slug = AcdcBuilder::with_schema_said(
        issuer.clone(),
        parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?,
    )
    .registry(registry.clone())
    .targeted_attributes(
        subject.clone(),
        Some(
            r#"{"dt":"2026-01-15T12:00:00Z","org_slug":"","display_name":"DevRandom Labs","primary_domain":"devrandom.co"}"#,
        ),
    )?
    .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Selo(SeloSchemaKind::Organization),
        &org_empty_slug,
        "Organization with empty `org_slug`",
    )?;

    let org_with_illegal_edge = AcdcBuilder::with_schema_said(
        issuer.clone(),
        parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?,
    )
    .registry(registry.clone())
    .targeted_attributes(
        subject.clone(),
        Some(
            r#"{"dt":"2026-01-15T12:00:00Z","org_slug":"devrandom","display_name":"DevRandom Labs","primary_domain":"devrandom.co"}"#,
        ),
    )?
    .edges(None, &[EdgeRule::new("parent", sample_said(0x56)?)])?
    .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Selo(SeloSchemaKind::Organization),
        &org_with_illegal_edge,
        "Organization with forbidden `e` block",
    )?;

    let valid_role =
        AcdcBuilder::with_schema_said(issuer.clone(), parse_said(SELO_ORG_ROLE_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(
                subject.clone(),
                Some(
                    r#"{"dt":"2026-01-15T12:00:00Z","org_aid":"EG1pNEy1o_dK7AC8jToeXrCOoJlgR8W9YlXEmEuwHs8b","role_kind":"OfficialOrganizationalRole","role_slugs":["security-admin"],"workspace_scope":"prod-eu"}"#,
                ),
            )?
            .edges(
                Some(EdgeOperator::I2I),
                &[EdgeRule::new("org", valid_org.said().clone())
                    .with_schema(parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?)
                    .with_operator(EdgeOperator::I2I)],
            )?
            .build()?;
    assert_json_schema_accepts(StandardSchema::Selo(SeloSchemaKind::OrgRole), &valid_role)?;

    let role_missing_edges =
        AcdcBuilder::with_schema_said(issuer, parse_said(SELO_ORG_ROLE_SCHEMA_SAID)?)
            .registry(registry)
            .targeted_attributes(
                subject,
                Some(
                    r#"{"dt":"2026-01-15T12:00:00Z","org_aid":"EG1pNEy1o_dK7AC8jToeXrCOoJlgR8W9YlXEmEuwHs8b","role_kind":"EngagementContextRole","role_slugs":["auditor"]}"#,
                ),
            )?
            .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Selo(SeloSchemaKind::OrgRole),
        &role_missing_edges,
        "OrgRole missing mandatory `e` section",
    )?;
    Ok(())
}

#[cfg(feature = "jsonschema")]
#[test]
fn selo_capability_grant_schema_accepts_valid_and_rejects_zero_ops_or_undeclared_keys()
-> TestOutcome {
    let issuer = sample_self_addressing_aid(0x19)?;
    let subject = sample_self_addressing_aid(0x1A)?;
    let registry = sample_said(0x25)?;

    let valid_grant = AcdcBuilder::with_schema_said(
        issuer.clone(),
        parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?,
    )
    .registry(registry.clone())
    .targeted_attributes(
        subject.clone(),
        Some(
            r#"{"dt":"2026-01-15T12:00:00Z","caveats":{"audiences":["EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"],"resources":["/org/acme/repos"],"allowed_ops":7,"ceilings":[{"dimension":"rpm","max_value":120}],"not_before_unix_s":1750000000,"expires_at_unix_s":1750086400,"remaining_delegation_depth":2}}"#,
        ),
    )?
    .build()?;
    assert_json_schema_accepts(
        StandardSchema::Selo(SeloSchemaKind::CapabilityGrant),
        &valid_grant,
    )?;

    let grant_zero_ops_and_extra_prop =
        AcdcBuilder::with_schema_said(issuer, parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?)
            .registry(registry)
            .targeted_attributes(
                subject,
                Some(
                    r#"{"dt":"2026-01-15T12:00:00Z","caveats":{"allowed_ops":0,"not_before_unix_s":1750000000,"expires_at_unix_s":1750086400,"remaining_delegation_depth":1,"undeclared":1}}"#,
                ),
            )?
            .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Selo(SeloSchemaKind::CapabilityGrant),
        &grant_zero_ops_and_extra_prop,
        "CapabilityGrant with allowed_ops=0 and undeclared caveat key",
    )?;
    Ok(())
}

#[cfg(feature = "jsonschema")]
#[test]
fn selo_oauth_client_and_idp_bridge_schemas_accept_valid_and_reject_adversarial_instances()
-> TestOutcome {
    let issuer = sample_self_addressing_aid(0x19)?;
    let subject = sample_self_addressing_aid(0x1A)?;
    let registry = sample_said(0x25)?;

    let valid_oauth =
        AcdcBuilder::with_schema_said(issuer.clone(), parse_said(SELO_OAUTH_CLIENT_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(
                subject.clone(),
                Some(
                    r#"{"dt":"2026-01-15T12:00:00Z","client_id":"selo-cli","redirect_uris":["https://app.selo.example/cb"],"token_binding":"DpopRequired","grant_types":["authorization_code"]}"#,
                ),
            )?
            .build()?;
    assert_json_schema_accepts(
        StandardSchema::Selo(SeloSchemaKind::OAuthClient),
        &valid_oauth,
    )?;

    let oauth_weak_binding =
        AcdcBuilder::with_schema_said(issuer.clone(), parse_said(SELO_OAUTH_CLIENT_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(
                subject.clone(),
                Some(
                    r#"{"dt":"2026-01-15T12:00:00Z","client_id":"selo-cli","redirect_uris":["https://app.selo.example/cb"],"token_binding":"BearerUnbound","grant_types":["authorization_code"]}"#,
                ),
            )?
            .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Selo(SeloSchemaKind::OAuthClient),
        &oauth_weak_binding,
        "OAuthClient downgrading DpopRequired enum",
    )?;

    let commitment_qb64 = sample_said(0x77)?.to_qb64();
    let idp_attrs = format!(
        r#"{{"dt":"{SAMPLE_ISSUED_AT}","issuer_origin":"https://idp.acme.example","salted_subject_hash_b3":"{commitment_qb64}","verified_at":"{SAMPLE_VERIFIED_AT}","expires_at":"{SAMPLE_EXPIRES_AT}"}}"#
    );
    let valid_idp = AcdcBuilder::with_schema_said(
        issuer.clone(),
        parse_said(SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID)?,
    )
    .registry(registry.clone())
    .targeted_attributes(subject.clone(), Some(&idp_attrs))?
    .build()?;
    assert_json_schema_accepts(
        StandardSchema::Selo(SeloSchemaKind::IdpBridgeAttestation),
        &valid_idp,
    )?;

    let idp_raw_pii_field = AcdcBuilder::with_schema_said(
        issuer,
        parse_said(SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID)?,
    )
    .registry(registry)
    .targeted_attributes(
        subject,
        Some(
            r#"{"dt":"2026-01-15T12:00:00Z","issuer_origin":"https://idp.acme.example","salted_subject_hash_b3":"alice@acme.example","verified_at":"2026-01-15T11:55:00Z","expires_at":"2026-01-16T12:00:00Z"}"#,
        ),
    )?
    .build()?;
    assert_json_schema_rejects_well_formed_acdc(
        StandardSchema::Selo(SeloSchemaKind::IdpBridgeAttestation),
        &idp_raw_pii_field,
        "IdpBridgeAttestation leaking non-44-char raw email in salted_subject_hash_b3",
    )?;
    Ok(())
}

// ============================================================================
// 3. Typed Domain ACDC Codecs (`build_acdc` <-> `from_acdc` & Rejections)
// ============================================================================

#[test]
fn selo_organization_acdc_round_trips_and_validates_against_schema() -> TestOutcome {
    let options = AcdcMintOptions {
        issuer: sample_self_addressing_aid(0x30)?,
        registry_said: sample_said(0x70)?,
        top_nonce: Some(sample_nonce(0x51)?),
        subject_nonce: Some(sample_nonce(0x52)?),
        disclosure: AcdcDisclosure::Full,
    };

    let organization = SeloOrganizationAcdc {
        subject_aid: sample_self_addressing_aid(0x31)?,
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        org_slug: "devrandom-labs".to_owned(),
        display_name: "DevRandom Labs GmbH".to_owned(),
        primary_domain: "devrandom.co".to_owned(),
    };

    let serialized = organization.build_acdc(&options)?;
    let acdc = decode_acdc(&serialized)?;
    assert_eq!(acdc.issuer(), &options.issuer);
    assert_eq!(
        acdc.registry(),
        Some(&AcdcField::Said(options.registry_said))
    );
    assert_eq!(
        acdc.schema(),
        &AcdcField::Said(parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?)
    );
    assert!(acdc.edges().is_none());

    let pinned = StandardSchema::Selo(SeloSchemaKind::Organization).pinned_schema()?;
    pinned.validate_credential_with_disclosure(
        serialized.as_bytes(),
        SchemaDisclosure::ExpandedOnly,
        TEST_JSON_LIMITS,
    )?;

    #[cfg(feature = "jsonschema")]
    assert_json_schema_accepts(
        StandardSchema::Selo(SeloSchemaKind::Organization),
        &serialized,
    )?;

    let decoded = SeloOrganizationAcdc::from_acdc(&acdc)?;
    assert_eq!(decoded, organization);
    Ok(())
}

#[test]
fn selo_org_role_acdc_round_trips_across_role_kinds_scopes_and_edge_operators() -> TestOutcome {
    let options = default_mint_options(0x32)?;
    let subject_aid = sample_basic_aid(0x33)?;
    let org_aid = sample_self_addressing_aid(0x34)?;
    let org_credential_said = sample_said(0x35)?;

    let variants = [
        SeloOrgRoleAcdc {
            subject_aid: subject_aid.clone(),
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            org_aid: org_aid.clone(),
            role_kind: OrgRoleKind::OfficialOrganizationalRole,
            role_slugs: vec!["managing-director".to_owned(), "key-custodian".to_owned()],
            workspace_scope: None,
            org_credential_said: org_credential_said.clone(),
            edge_operator: EdgeOperator::I2I,
        },
        SeloOrgRoleAcdc {
            subject_aid: subject_aid.clone(),
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            org_aid: org_aid.clone(),
            role_kind: OrgRoleKind::OfficialOrganizationalRole,
            role_slugs: vec!["release-approver".to_owned()],
            workspace_scope: Some("ws-core-prod".to_owned()),
            org_credential_said: org_credential_said.clone(),
            edge_operator: EdgeOperator::Di2I,
        },
        SeloOrgRoleAcdc {
            subject_aid: subject_aid.clone(),
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            org_aid: org_aid.clone(),
            role_kind: OrgRoleKind::EngagementContextRole,
            role_slugs: vec!["external-auditor".to_owned()],
            workspace_scope: None,
            org_credential_said: org_credential_said.clone(),
            edge_operator: EdgeOperator::Di2I,
        },
        SeloOrgRoleAcdc {
            subject_aid,
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            org_aid,
            role_kind: OrgRoleKind::EngagementContextRole,
            role_slugs: vec!["contractor".to_owned(), "observer".to_owned()],
            workspace_scope: Some("ws-audit-2026".to_owned()),
            org_credential_said,
            edge_operator: EdgeOperator::I2I,
        },
    ];

    let pinned = StandardSchema::Selo(SeloSchemaKind::OrgRole).pinned_schema()?;
    for expected in &variants {
        let serialized = expected.build_acdc(&options)?;
        pinned.validate_credential_with_disclosure(
            serialized.as_bytes(),
            SchemaDisclosure::ExpandedOnly,
            TEST_JSON_LIMITS,
        )?;
        #[cfg(feature = "jsonschema")]
        assert_json_schema_accepts(StandardSchema::Selo(SeloSchemaKind::OrgRole), &serialized)?;

        let wire_json: Value = serde_json::from_slice(serialized.as_bytes())?;
        assert_eq!(
            wire_json.pointer("/e/org/s").and_then(Value::as_str),
            Some(SELO_ORGANIZATION_SCHEMA_SAID)
        );
        assert_eq!(
            wire_json.pointer("/e/org/n").and_then(Value::as_str),
            Some(expected.org_credential_said.to_qb64().as_str())
        );

        let acdc = decode_acdc(&serialized)?;
        let round_tripped = SeloOrgRoleAcdc::from_acdc(&acdc)?;
        assert_eq!(&round_tripped, expected);
    }
    Ok(())
}

#[test]
fn selo_capability_grant_acdc_round_trips_root_and_delegated_multi_dimension_caveats() -> TestOutcome
{
    let options = default_mint_options(0x36)?;
    let caveats = multi_dimension_caveats()?;
    let subject_aid = sample_self_addressing_aid(0x37)?;

    let root_grant = SeloCapabilityGrantAcdc {
        subject_aid: subject_aid.clone(),
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        caveats: caveats.clone(),
        authority_edge: None,
    };
    let root_serialized = root_grant.build_acdc(&options)?;
    let root_acdc = decode_acdc(&root_serialized)?;
    assert!(root_acdc.edges().is_none());

    let pinned = StandardSchema::Selo(SeloSchemaKind::CapabilityGrant).pinned_schema()?;
    pinned.validate_credential_with_disclosure(
        root_serialized.as_bytes(),
        SchemaDisclosure::ExpandedOnly,
        TEST_JSON_LIMITS,
    )?;
    #[cfg(feature = "jsonschema")]
    assert_json_schema_accepts(
        StandardSchema::Selo(SeloSchemaKind::CapabilityGrant),
        &root_serialized,
    )?;
    assert_eq!(SeloCapabilityGrantAcdc::from_acdc(&root_acdc)?, root_grant);

    let delegated_grant = SeloCapabilityGrantAcdc {
        subject_aid,
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        caveats,
        authority_edge: Some(
            EdgeRule::new("authority", root_serialized.said().clone())
                .with_schema(parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?)
                .with_operator(EdgeOperator::Di2I),
        ),
    };
    let delegated_serialized = delegated_grant.build_acdc(&options)?;
    let delegated_acdc = decode_acdc(&delegated_serialized)?;
    assert!(delegated_acdc.edges().is_some());

    pinned.validate_credential_with_disclosure(
        delegated_serialized.as_bytes(),
        SchemaDisclosure::ExpandedOnly,
        TEST_JSON_LIMITS,
    )?;
    #[cfg(feature = "jsonschema")]
    assert_json_schema_accepts(
        StandardSchema::Selo(SeloSchemaKind::CapabilityGrant),
        &delegated_serialized,
    )?;
    assert_eq!(
        SeloCapabilityGrantAcdc::from_acdc(&delegated_acdc)?,
        delegated_grant
    );
    Ok(())
}

#[test]
fn selo_oauth_client_and_idp_bridge_attestation_acdcs_round_trip() -> TestOutcome {
    let options = default_mint_options(0x38)?;

    let oauth_client = SeloOAuthClientAcdc {
        subject_aid: sample_self_addressing_aid(0x39)?,
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        client_id: "selo-desktop-pkce".to_owned(),
        redirect_uris: vec![
            "https://console.selo.example/oauth/callback".to_owned(),
            "http://127.0.0.1:8400/callback".to_owned(),
        ],
        token_binding: ClientTokenBindingPolicy::DpopRequired,
        grant_types: vec!["authorization_code".to_owned(), "refresh_token".to_owned()],
    };
    let oauth_serialized = oauth_client.build_acdc(&options)?;
    StandardSchema::Selo(SeloSchemaKind::OAuthClient)
        .pinned_schema()?
        .validate_credential_with_disclosure(
            oauth_serialized.as_bytes(),
            SchemaDisclosure::ExpandedOnly,
            TEST_JSON_LIMITS,
        )?;
    #[cfg(feature = "jsonschema")]
    assert_json_schema_accepts(
        StandardSchema::Selo(SeloSchemaKind::OAuthClient),
        &oauth_serialized,
    )?;
    let oauth_acdc = decode_acdc(&oauth_serialized)?;
    assert_eq!(SeloOAuthClientAcdc::from_acdc(&oauth_acdc)?, oauth_client);

    let attestation = SeloIdpBridgeAttestationAcdc {
        subject_aid: sample_basic_aid(0x3A)?,
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        issuer_origin: "https://login.enterprise.example".to_owned(),
        salted_subject_hash_b3: sample_said(0x7B)?,
        verified_at: SAMPLE_VERIFIED_AT.to_owned(),
        expires_at: SAMPLE_EXPIRES_AT.to_owned(),
    };
    let idp_serialized = attestation.build_acdc(&options)?;
    StandardSchema::Selo(SeloSchemaKind::IdpBridgeAttestation)
        .pinned_schema()?
        .validate_credential_with_disclosure(
            idp_serialized.as_bytes(),
            SchemaDisclosure::ExpandedOnly,
            TEST_JSON_LIMITS,
        )?;
    #[cfg(feature = "jsonschema")]
    assert_json_schema_accepts(
        StandardSchema::Selo(SeloSchemaKind::IdpBridgeAttestation),
        &idp_serialized,
    )?;
    let idp_acdc = decode_acdc(&idp_serialized)?;
    assert_eq!(
        SeloIdpBridgeAttestationAcdc::from_acdc(&idp_acdc)?,
        attestation
    );
    Ok(())
}

#[test]
fn selo_designated_aliases_public_acdc_round_trips_did_webs_resolver_layout() -> TestOutcome {
    let public_options = default_mint_options(0x3B)?;
    let controller_qb64 = public_options
        .issuer
        .as_saider()
        .ok_or("expected self-addressing controller AID")?
        .to_qb64();
    let alias_primary = format!("did:webs:identity.acme.example:controllers:{controller_qb64}");
    let alias_backup = format!("did:webs:backup.acme.example%3A8443:keri:{controller_qb64}");

    let public_aliases = SeloDesignatedAliasesAcdc {
        visibility: DesignatedAliasesVisibility::Public,
        subject_aid: None,
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        ids: vec![alias_primary.clone(), alias_backup],
    };
    let public_serialized = public_aliases.build_acdc(&public_options)?;
    StandardSchema::Gleif(GleifSchemaKind::DesignatedAliasesPublic)
        .pinned_schema()?
        .validate_credential_with_disclosure(
            public_serialized.as_bytes(),
            SchemaDisclosure::ExpandedOnly,
            TEST_JSON_LIMITS,
        )?;
    #[cfg(feature = "jsonschema")]
    assert_json_schema_accepts(
        StandardSchema::Gleif(GleifSchemaKind::DesignatedAliasesPublic),
        &public_serialized,
    )?;

    let public_wire: Value = serde_json::from_slice(public_serialized.as_bytes())?;
    assert_eq!(
        public_wire.get("s").and_then(Value::as_str),
        Some(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)
    );
    let public_attr_d = public_wire
        .pointer("/a/d")
        .and_then(Value::as_str)
        .ok_or("missing `a.d` SAID in DesignatedAliasesPublic")?;
    assert_eq!(public_attr_d.len(), 44);
    assert_eq!(
        public_wire.pointer("/a/dt").and_then(Value::as_str),
        Some(SAMPLE_ISSUED_AT)
    );
    assert_eq!(
        public_wire.pointer("/a/ids/0").and_then(Value::as_str),
        Some(alias_primary.as_str())
    );
    assert!(public_wire.pointer("/a/i").is_none());
    assert!(public_wire.get("r").and_then(Value::as_object).is_some());

    let public_acdc = decode_acdc(&public_serialized)?;
    assert_eq!(
        SeloDesignatedAliasesAcdc::from_acdc(&public_acdc)?,
        public_aliases
    );
    Ok(())
}

#[test]
fn selo_designated_aliases_private_acdc_round_trips_blinded_did_webs_resolver_layout() -> TestOutcome
{
    let issuer = sample_self_addressing_aid(0x3C)?;
    let controller_qb64 = issuer
        .as_saider()
        .ok_or("expected self-addressing controller AID")?
        .to_qb64();
    let alias_primary = format!("did:webs:private.acme.example:vault:{controller_qb64}");
    let private_options = AcdcMintOptions {
        issuer,
        registry_said: sample_said(0x7C)?,
        top_nonce: Some(sample_nonce(0x61)?),
        subject_nonce: Some(sample_nonce(0x62)?),
        disclosure: AcdcDisclosure::Full,
    };

    let private_aliases = SeloDesignatedAliasesAcdc {
        visibility: DesignatedAliasesVisibility::Private,
        subject_aid: None,
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        ids: vec![alias_primary.clone()],
    };
    let private_serialized = private_aliases.build_acdc(&private_options)?;
    StandardSchema::Gleif(GleifSchemaKind::DesignatedAliasesPrivate)
        .pinned_schema()?
        .validate_credential_with_disclosure(
            private_serialized.as_bytes(),
            SchemaDisclosure::ExpandedOnly,
            TEST_JSON_LIMITS,
        )?;
    #[cfg(feature = "jsonschema")]
    assert_json_schema_accepts(
        StandardSchema::Gleif(GleifSchemaKind::DesignatedAliasesPrivate),
        &private_serialized,
    )?;

    let private_wire: Value = serde_json::from_slice(private_serialized.as_bytes())?;
    assert_eq!(
        private_wire.get("s").and_then(Value::as_str),
        Some(DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID)
    );
    assert_eq!(
        private_wire
            .pointer("/a/d")
            .and_then(Value::as_str)
            .map(str::len),
        Some(44)
    );
    assert_eq!(
        private_wire.pointer("/a/dt").and_then(Value::as_str),
        Some(SAMPLE_ISSUED_AT)
    );
    assert_eq!(
        private_wire.pointer("/a/ids/0").and_then(Value::as_str),
        Some(alias_primary.as_str())
    );
    assert!(private_wire.pointer("/r/privacyDisclaimer/l").is_some());

    let private_acdc = decode_acdc(&private_serialized)?;
    assert_eq!(
        SeloDesignatedAliasesAcdc::from_acdc(&private_acdc)?,
        private_aliases
    );
    Ok(())
}

#[test]
fn typed_codecs_reject_wrong_schema_said_with_wrong_schema_error() -> TestOutcome {
    let options = default_mint_options(0x3D)?;
    let org_serialized = SeloOrganizationAcdc {
        subject_aid: sample_self_addressing_aid(0x3E)?,
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        org_slug: "acme".to_owned(),
        display_name: "Acme Corp".to_owned(),
        primary_domain: "acme.example".to_owned(),
    }
    .build_acdc(&options)?;
    let org_acdc = decode_acdc(&org_serialized)?;

    assert!(matches!(
        SeloOrgRoleAcdc::from_acdc(&org_acdc),
        Err(SchemaCodecError::WrongSchema)
    ));
    assert!(matches!(
        SeloCapabilityGrantAcdc::from_acdc(&org_acdc),
        Err(SchemaCodecError::WrongSchema)
    ));
    assert!(matches!(
        SeloOAuthClientAcdc::from_acdc(&org_acdc),
        Err(SchemaCodecError::WrongSchema)
    ));
    assert!(matches!(
        SeloIdpBridgeAttestationAcdc::from_acdc(&org_acdc),
        Err(SchemaCodecError::WrongSchema)
    ));
    assert!(matches!(
        SeloDesignatedAliasesAcdc::from_acdc(&org_acdc),
        Err(SchemaCodecError::WrongSchema)
    ));

    let oauth_serialized = SeloOAuthClientAcdc {
        subject_aid: sample_self_addressing_aid(0x3F)?,
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        client_id: "acme-web".to_owned(),
        redirect_uris: vec!["https://acme.example/cb".to_owned()],
        token_binding: ClientTokenBindingPolicy::DpopRequired,
        grant_types: vec!["authorization_code".to_owned()],
    }
    .build_acdc(&options)?;
    let oauth_acdc = decode_acdc(&oauth_serialized)?;
    assert!(matches!(
        SeloOrganizationAcdc::from_acdc(&oauth_acdc),
        Err(SchemaCodecError::WrongSchema)
    ));
    Ok(())
}

#[test]
fn typed_codecs_reject_compacted_or_malformed_attributes_blocks() -> TestOutcome {
    let compact_options = mint_options_with_disclosure(
        0x46,
        AcdcDisclosure::Selective {
            attributes: SectionDisclosure::CompactSaid,
            edges: SectionDisclosure::Expanded,
            rules: SectionDisclosure::Expanded,
        },
    )?;

    let compact_org = decode_acdc(
        &SeloOrganizationAcdc {
            subject_aid: sample_self_addressing_aid(0x47)?,
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            org_slug: "acme".to_owned(),
            display_name: "Acme".to_owned(),
            primary_domain: "acme.example".to_owned(),
        }
        .build_acdc(&compact_options)?,
    )?;
    assert!(matches!(
        SeloOrganizationAcdc::from_acdc(&compact_org),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let compact_role = decode_acdc(
        &SeloOrgRoleAcdc {
            subject_aid: sample_self_addressing_aid(0x48)?,
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            org_aid: sample_self_addressing_aid(0x49)?,
            role_kind: OrgRoleKind::OfficialOrganizationalRole,
            role_slugs: vec!["admin".to_owned()],
            workspace_scope: None,
            org_credential_said: sample_said(0x4A)?,
            edge_operator: EdgeOperator::I2I,
        }
        .build_acdc(&compact_options)?,
    )?;
    assert!(matches!(
        SeloOrgRoleAcdc::from_acdc(&compact_role),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let compact_grant = decode_acdc(
        &SeloCapabilityGrantAcdc {
            subject_aid: sample_self_addressing_aid(0x4B)?,
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            caveats: multi_dimension_caveats()?,
            authority_edge: None,
        }
        .build_acdc(&compact_options)?,
    )?;
    assert!(matches!(
        SeloCapabilityGrantAcdc::from_acdc(&compact_grant),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let missing_slug_org = decode_acdc(
        &AcdcBuilder::with_schema_said(
            sample_self_addressing_aid(0x4C)?,
            parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?,
        )
        .registry(sample_said(0x4D)?)
        .targeted_attributes(
            sample_self_addressing_aid(0x4E)?,
            Some(r#"{"dt":"2026-01-15T12:00:00Z","display_name":"Acme","primary_domain":"acme.example"}"#),
        )?
        .build()?,
    )?;
    assert!(matches!(
        SeloOrganizationAcdc::from_acdc(&missing_slug_org),
        Err(SchemaCodecError::MalformedAttributes)
    ));
    Ok(())
}

#[test]
fn selo_org_role_and_edge_forbidden_codecs_reject_missing_or_malformed_edges() -> TestOutcome {
    let issuer = sample_self_addressing_aid(0x50)?;
    let subject = sample_self_addressing_aid(0x51)?;
    let registry = sample_said(0x52)?;
    let valid_role_attrs = r#"{"dt":"2026-01-15T12:00:00Z","org_aid":"EG1pNEy1o_dK7AC8jToeXrCOoJlgR8W9YlXEmEuwHs8b","role_kind":"OfficialOrganizationalRole","role_slugs":["maintainer"]}"#;

    let role_without_edges = decode_acdc(
        &AcdcBuilder::with_schema_said(issuer.clone(), parse_said(SELO_ORG_ROLE_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(subject.clone(), Some(valid_role_attrs))?
            .build()?,
    )?;
    assert!(matches!(
        SeloOrgRoleAcdc::from_acdc(&role_without_edges),
        Err(SchemaCodecError::MalformedEdges)
    ));

    let role_without_org_label = decode_acdc(
        &AcdcBuilder::with_schema_said(issuer.clone(), parse_said(SELO_ORG_ROLE_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(subject.clone(), Some(valid_role_attrs))?
            .edges(
                Some(EdgeOperator::I2I),
                &[EdgeRule::new("wrong_label", sample_said(0x53)?)
                    .with_schema(parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?)
                    .with_operator(EdgeOperator::I2I)],
            )?
            .build()?,
    )?;
    assert!(matches!(
        SeloOrgRoleAcdc::from_acdc(&role_without_org_label),
        Err(SchemaCodecError::MalformedEdges)
    ));

    let role_with_compacted_edges = decode_acdc(
        &AcdcBuilder::with_schema_said(issuer.clone(), parse_said(SELO_ORG_ROLE_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(subject.clone(), Some(valid_role_attrs))?
            .edges(
                Some(EdgeOperator::I2I),
                &[EdgeRule::new("org", sample_said(0x54)?)
                    .with_schema(parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?)
                    .with_operator(EdgeOperator::I2I)],
            )?
            .disclosure(AcdcDisclosure::Selective {
                attributes: SectionDisclosure::Expanded,
                edges: SectionDisclosure::CompactSaid,
                rules: SectionDisclosure::Expanded,
            })
            .build()?,
    )?;
    assert!(matches!(
        SeloOrgRoleAcdc::from_acdc(&role_with_compacted_edges),
        Err(SchemaCodecError::MalformedEdges)
    ));

    let org_with_forbidden_edge = decode_acdc(
        &AcdcBuilder::with_schema_said(issuer, parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?)
            .registry(registry)
            .targeted_attributes(
                subject,
                Some(
                    r#"{"dt":"2026-01-15T12:00:00Z","org_slug":"acme","display_name":"Acme","primary_domain":"acme.example"}"#,
                ),
            )?
            .edges(None, &[EdgeRule::new("org", sample_said(0x55)?)])?
            .build()?,
    )?;
    assert!(matches!(
        SeloOrganizationAcdc::from_acdc(&org_with_forbidden_edge),
        Err(SchemaCodecError::MalformedEdges)
    ));
    Ok(())
}

#[test]
fn selo_capability_grant_from_acdc_rejects_malformed_caveat_payloads() -> TestOutcome {
    let issuer = sample_self_addressing_aid(0x60)?;
    let subject = sample_self_addressing_aid(0x61)?;
    let registry = sample_said(0x62)?;

    let inverted_window = decode_acdc(
        &AcdcBuilder::with_schema_said(
            issuer.clone(),
            parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?,
        )
        .registry(registry.clone())
        .targeted_attributes(
            subject.clone(),
            Some(
                r#"{"dt":"2026-01-15T12:00:00Z","caveats":{"allowed_ops":1,"not_before_unix_s":1800000000,"expires_at_unix_s":1700000000,"remaining_delegation_depth":1}}"#,
            ),
        )?
        .build()?,
    )?;
    assert!(matches!(
        SeloCapabilityGrantAcdc::from_acdc(&inverted_window),
        Err(SchemaCodecError::Caveat(
            CaveatDecodeError::EmptyOrInvertedOnMint
        ))
    ));

    let unknown_caveat_key = decode_acdc(
        &AcdcBuilder::with_schema_said(
            issuer.clone(),
            parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?,
        )
        .registry(registry.clone())
        .targeted_attributes(
            subject.clone(),
            Some(
                r#"{"dt":"2026-01-15T12:00:00Z","caveats":{"allowed_ops":3,"not_before_unix_s":1700000000,"expires_at_unix_s":1800000000,"remaining_delegation_depth":1,"bypass":true}}"#,
            ),
        )?
        .build()?,
    )?;
    assert!(matches!(
        SeloCapabilityGrantAcdc::from_acdc(&unknown_caveat_key),
        Err(SchemaCodecError::Caveat(CaveatDecodeError::UnknownField))
    ));

    let traversal_prefix = decode_acdc(
        &AcdcBuilder::with_schema_said(
            issuer.clone(),
            parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?,
        )
        .registry(registry.clone())
        .targeted_attributes(
            subject.clone(),
            Some(
                r#"{"dt":"2026-01-15T12:00:00Z","caveats":{"resources":["/org/../root"],"allowed_ops":3,"not_before_unix_s":1700000000,"expires_at_unix_s":1800000000,"remaining_delegation_depth":1}}"#,
            ),
        )?
        .build()?,
    )?;
    assert!(matches!(
        SeloCapabilityGrantAcdc::from_acdc(&traversal_prefix),
        Err(SchemaCodecError::Caveat(
            CaveatDecodeError::InvalidResourcePrefix
        ))
    ));

    let duplicate_ceiling = decode_acdc(
        &AcdcBuilder::with_schema_said(issuer, parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?)
            .registry(registry)
            .targeted_attributes(
                subject,
                Some(
                    r#"{"dt":"2026-01-15T12:00:00Z","caveats":{"allowed_ops":3,"ceilings":[{"dimension":"rpm","max_value":10},{"dimension":"rpm","max_value":20}],"not_before_unix_s":1700000000,"expires_at_unix_s":1800000000,"remaining_delegation_depth":1}}"#,
                ),
            )?
            .build()?,
    )?;
    assert!(matches!(
        SeloCapabilityGrantAcdc::from_acdc(&duplicate_ceiling),
        Err(SchemaCodecError::Caveat(
            CaveatDecodeError::DuplicateCeilingDimension
        ))
    ));
    Ok(())
}

#[test]
fn selo_organization_and_idp_bridge_build_acdc_reject_malformed_timestamps_without_jsonschema()
-> TestOutcome {
    let options = default_mint_options(0x63)?;
    let subject_aid = sample_self_addressing_aid(0x64)?;

    let bad_org = SeloOrganizationAcdc {
        subject_aid: subject_aid.clone(),
        issued_at: "not-a-timestamp".to_owned(),
        org_slug: "acme".to_owned(),
        display_name: "Acme Corp".to_owned(),
        primary_domain: "acme.example".to_owned(),
    };
    assert!(matches!(
        bad_org.build_acdc(&options),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let commitment = sample_said(0x65)?;
    let bad_idp_issued_at = SeloIdpBridgeAttestationAcdc {
        subject_aid: subject_aid.clone(),
        issued_at: "not-a-timestamp".to_owned(),
        issuer_origin: "https://idp.acme.example".to_owned(),
        salted_subject_hash_b3: commitment.clone(),
        verified_at: SAMPLE_VERIFIED_AT.to_owned(),
        expires_at: SAMPLE_EXPIRES_AT.to_owned(),
    };
    assert!(matches!(
        bad_idp_issued_at.build_acdc(&options),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let bad_idp_verified_at = SeloIdpBridgeAttestationAcdc {
        subject_aid: subject_aid.clone(),
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        issuer_origin: "https://idp.acme.example".to_owned(),
        salted_subject_hash_b3: commitment.clone(),
        verified_at: "2026-99-99".to_owned(),
        expires_at: SAMPLE_EXPIRES_AT.to_owned(),
    };
    assert!(matches!(
        bad_idp_verified_at.build_acdc(&options),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let bad_idp_expires_at = SeloIdpBridgeAttestationAcdc {
        subject_aid,
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        issuer_origin: "https://idp.acme.example".to_owned(),
        salted_subject_hash_b3: commitment,
        verified_at: SAMPLE_VERIFIED_AT.to_owned(),
        expires_at: "garbage".to_owned(),
    };
    assert!(matches!(
        bad_idp_expires_at.build_acdc(&options),
        Err(SchemaCodecError::MalformedAttributes)
    ));
    Ok(())
}

#[test]
fn remaining_typed_codecs_and_from_acdc_reject_malformed_timestamps_without_jsonschema()
-> TestOutcome {
    let options = default_mint_options(0x66)?;
    let subject_aid = sample_self_addressing_aid(0x67)?;

    let bad_role = SeloOrgRoleAcdc {
        subject_aid: subject_aid.clone(),
        issued_at: "not-a-timestamp".to_owned(),
        org_aid: sample_self_addressing_aid(0x68)?,
        role_kind: OrgRoleKind::OfficialOrganizationalRole,
        role_slugs: vec!["admin".to_owned()],
        workspace_scope: None,
        org_credential_said: sample_said(0x69)?,
        edge_operator: EdgeOperator::I2I,
    };
    assert!(matches!(
        bad_role.build_acdc(&options),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let bad_grant = SeloCapabilityGrantAcdc {
        subject_aid: subject_aid.clone(),
        issued_at: "not-a-timestamp".to_owned(),
        caveats: multi_dimension_caveats()?,
        authority_edge: None,
    };
    assert!(matches!(
        bad_grant.build_acdc(&options),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let bad_oauth = SeloOAuthClientAcdc {
        subject_aid: subject_aid.clone(),
        issued_at: "not-a-timestamp".to_owned(),
        client_id: "selo-cli".to_owned(),
        redirect_uris: vec!["https://app.selo.example/cb".to_owned()],
        token_binding: ClientTokenBindingPolicy::DpopRequired,
        grant_types: vec!["authorization_code".to_owned()],
    };
    assert!(matches!(
        bad_oauth.build_acdc(&options),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let bad_aliases = SeloDesignatedAliasesAcdc {
        visibility: DesignatedAliasesVisibility::Public,
        subject_aid: None,
        issued_at: "not-a-timestamp".to_owned(),
        ids: vec![
            "did:webs:acme.example:id:EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao".to_owned(),
        ],
    };
    assert!(matches!(
        bad_aliases.build_acdc(&options),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let raw_bad_dt_org = decode_acdc(
        &AcdcBuilder::with_schema_said(
            options.issuer,
            parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?,
        )
        .registry(options.registry_said)
        .targeted_attributes(
            subject_aid,
            Some(
                r#"{"dt":"not-a-timestamp","org_slug":"acme","display_name":"Acme","primary_domain":"acme.example"}"#,
            ),
        )?
        .build()?,
    )?;
    assert!(matches!(
        SeloOrganizationAcdc::from_acdc(&raw_bad_dt_org),
        Err(SchemaCodecError::MalformedAttributes)
    ));
    Ok(())
}

// ============================================================================
// 4. R3 Council Regression Tests (`CLAUDE-H1`, `CLAUDE-L3`, `AGY-M1` — `no_std`)
// ============================================================================

fn reserialize_without_registry(base: &Acdc<'static>) -> Result<Acdc<'static>, Box<dyn Error>> {
    let mutated = Acdc::new(AcdcFields {
        said: base.said().clone(),
        nonce: base.nonce().cloned(),
        issuer: base.issuer().clone(),
        registry: None,
        schema: base.schema().clone(),
        attributes: base.attribute_alternate().cloned(),
        edges: base.edges().cloned(),
        rules: base.rules().cloned(),
    })
    .serialize()?;
    Ok(decode_acdc(&mutated)?)
}

fn reserialize_with_rules(
    base: &Acdc<'static>,
    rules: Option<AcdcField<'static, SadBlock<'static>>>,
) -> Result<Acdc<'static>, Box<dyn Error>> {
    let mutated = Acdc::new(AcdcFields {
        said: base.said().clone(),
        nonce: base.nonce().cloned(),
        issuer: base.issuer().clone(),
        registry: base.registry().cloned(),
        schema: base.schema().clone(),
        attributes: base.attribute_alternate().cloned(),
        edges: base.edges().cloned(),
        rules,
    })
    .serialize()?;
    Ok(decode_acdc(&mutated)?)
}

fn build_raw_capability_grant_with_edge(
    options: &AcdcMintOptions,
    subject_aid: &Identifier<'static>,
    caveats: &CaveatSet,
    edge: EdgeRule<'static>,
) -> Result<Acdc<'static>, Box<dyn Error>> {
    let caveats_json = caveats.encode_json_value()?;
    let attrs = format!(r#"{{"dt":"{SAMPLE_ISSUED_AT}","caveats":{caveats_json}}}"#);
    let serialized = AcdcBuilder::with_schema_said(
        options.issuer.clone(),
        parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?,
    )
    .registry(options.registry_said.clone())
    .targeted_attributes(subject_aid.clone(), Some(&attrs))?
    .edges(None, &[edge])?
    .build()?;
    Ok(decode_acdc(&serialized)?)
}

fn assert_capability_grant_rejects_authority_edge(
    options: &AcdcMintOptions,
    subject_aid: &Identifier<'static>,
    caveats: &CaveatSet,
    edge: EdgeRule<'static>,
) -> TestOutcome {
    let candidate = SeloCapabilityGrantAcdc {
        subject_aid: subject_aid.clone(),
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        caveats: caveats.clone(),
        authority_edge: Some(edge.clone()),
    };
    assert!(
        matches!(
            candidate.build_acdc(options),
            Err(SchemaCodecError::MalformedEdges)
        ),
        "expected build_acdc MalformedEdges for edge {edge:?}"
    );

    let raw_acdc = build_raw_capability_grant_with_edge(options, subject_aid, caveats, edge)?;
    assert!(
        matches!(
            SeloCapabilityGrantAcdc::from_acdc(&raw_acdc),
            Err(SchemaCodecError::MalformedEdges)
        ),
        "expected from_acdc MalformedEdges"
    );
    Ok(())
}

#[test]
fn claude_h1_capability_grant_enforces_parent_schema_allowlist_and_authority_operators()
-> TestOutcome {
    let options = default_mint_options(0x70)?;
    let subject_aid = sample_self_addressing_aid(0x71)?;
    let caveats = multi_dimension_caveats()?;
    let parent_node = sample_said(0x72)?;

    assert_capability_grant_rejects_authority_edge(
        &options,
        &subject_aid,
        &caveats,
        EdgeRule::new("authority", parent_node.clone()).with_operator(EdgeOperator::Di2I),
    )?;

    assert_capability_grant_rejects_authority_edge(
        &options,
        &subject_aid,
        &caveats,
        EdgeRule::new("authority", parent_node.clone())
            .with_schema(parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?)
            .with_operator(EdgeOperator::Ni2I),
    )?;

    for non_authority_schema in [
        SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID,
        SELO_OAUTH_CLIENT_SCHEMA_SAID,
        GLEIF_OOR_AUTH_SCHEMA_SAID,
        GLEIF_ECR_AUTH_SCHEMA_SAID,
        GLEIF_IXBRL_ATTESTATION_SCHEMA_SAID,
        DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID,
        DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID,
    ] {
        let disallowed_edge = EdgeRule::new("authority", parent_node.clone())
            .with_schema(parse_said(non_authority_schema)?)
            .with_operator(EdgeOperator::I2I);
        assert_capability_grant_rejects_authority_edge(
            &options,
            &subject_aid,
            &caveats,
            disallowed_edge,
        )?;
    }

    for allowed_schema in [
        SELO_CAPABILITY_GRANT_SCHEMA_SAID,
        SELO_ORG_ROLE_SCHEMA_SAID,
        GLEIF_OOR_SCHEMA_SAID,
    ] {
        for operator in [EdgeOperator::I2I, EdgeOperator::Di2I] {
            let allowed_grant = SeloCapabilityGrantAcdc {
                subject_aid: subject_aid.clone(),
                issued_at: SAMPLE_ISSUED_AT.to_owned(),
                caveats: caveats.clone(),
                authority_edge: Some(
                    EdgeRule::new("authority", parent_node.clone())
                        .with_schema(parse_said(allowed_schema)?)
                        .with_operator(operator),
                ),
            };
            let minted = allowed_grant.build_acdc(&options)?;
            let decoded = decode_acdc(&minted)?;
            assert_eq!(SeloCapabilityGrantAcdc::from_acdc(&decoded)?, allowed_grant);
        }
    }
    Ok(())
}

fn assert_idp_bridge_window_rejected(
    options: &AcdcMintOptions,
    subject_aid: &Identifier<'static>,
    commitment: &Said<'static>,
    verified_at: &str,
    expires_at: &str,
) -> TestOutcome {
    let bad_attestation = SeloIdpBridgeAttestationAcdc {
        subject_aid: subject_aid.clone(),
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        issuer_origin: "https://idp.acme.example".to_owned(),
        salted_subject_hash_b3: commitment.clone(),
        verified_at: verified_at.to_owned(),
        expires_at: expires_at.to_owned(),
    };
    assert!(matches!(
        bad_attestation.build_acdc(options),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let commitment_qb64 = commitment.to_qb64();
    let raw_attrs = format!(
        r#"{{"dt":"{SAMPLE_ISSUED_AT}","issuer_origin":"https://idp.acme.example","salted_subject_hash_b3":"{commitment_qb64}","verified_at":"{verified_at}","expires_at":"{expires_at}"}}"#
    );
    let raw_serialized = AcdcBuilder::with_schema_said(
        options.issuer.clone(),
        parse_said(SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID)?,
    )
    .registry(options.registry_said.clone())
    .targeted_attributes(subject_aid.clone(), Some(&raw_attrs))?
    .build()?;
    let raw_acdc = decode_acdc(&raw_serialized)?;
    assert!(matches!(
        SeloIdpBridgeAttestationAcdc::from_acdc(&raw_acdc),
        Err(SchemaCodecError::MalformedAttributes)
    ));
    Ok(())
}

#[test]
fn claude_l3_idp_bridge_attestation_requires_verified_at_strictly_before_expires_at() -> TestOutcome
{
    let options = default_mint_options(0x73)?;
    let subject_aid = sample_self_addressing_aid(0x74)?;
    let commitment = sample_said(0x75)?;

    // Identical instant (equal string and offset-equivalent UTC instant).
    assert_idp_bridge_window_rejected(
        &options,
        &subject_aid,
        &commitment,
        "2026-01-15T12:00:00Z",
        "2026-01-15T12:00:00Z",
    )?;
    assert_idp_bridge_window_rejected(
        &options,
        &subject_aid,
        &commitment,
        "2026-01-15T13:00:00+01:00",
        "2026-01-15T12:00:00Z",
    )?;

    // Inverted order (`verified_at > expires_at`).
    assert_idp_bridge_window_rejected(
        &options,
        &subject_aid,
        &commitment,
        "2026-01-16T12:00:01Z",
        "2026-01-16T12:00:00Z",
    )?;
    Ok(())
}

fn private_aliases_with_non_cesr_subject_nonce(
    valid_private: &Acdc<'static>,
) -> Result<Acdc<'static>, Box<dyn Error>> {
    let placeholder = "############################################";
    let mut attr_bytes = format!(
        r#"{{"d":"{placeholder}","u":"not-a-cesr-nonce","dt":"{SAMPLE_ISSUED_AT}","ids":["did:webs:private.acme.example:vault:EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"]}}"#
    )
    .into_bytes();
    SadCodes::from_pairs(&[("d", DigestCode::Blake3_256)])?.saidify(&mut attr_bytes)?;
    let attr_block = SadBlock::verbatim(Cow::Owned(String::from_utf8(attr_bytes)?));

    let forged = Acdc::new(AcdcFields {
        said: valid_private.said().clone(),
        nonce: valid_private.nonce().cloned(),
        issuer: valid_private.issuer().clone(),
        registry: valid_private.registry().cloned(),
        schema: valid_private.schema().clone(),
        attributes: Some(AcdcAttributes::Section(AcdcField::Block(attr_block))),
        edges: None,
        rules: valid_private.rules().cloned(),
    })
    .serialize()?;
    Ok(decode_acdc(&forged)?)
}

#[test]
fn agy_m1_designated_aliases_from_acdc_enforces_rules_registry_and_cesr_subject_nonce_in_no_std()
-> TestOutcome {
    let public_options = default_mint_options(0x76)?;
    let alias = "did:webs:acme.example:id:EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao".to_owned();
    let valid_public = decode_acdc(
        &SeloDesignatedAliasesAcdc {
            visibility: DesignatedAliasesVisibility::Public,
            subject_aid: None,
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            ids: vec![alias.clone()],
        }
        .build_acdc(&public_options)?,
    )?;

    let missing_rules = reserialize_with_rules(&valid_public, None)?;
    assert!(matches!(
        SeloDesignatedAliasesAcdc::from_acdc(&missing_rules),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let compacted_rules =
        reserialize_with_rules(&valid_public, Some(AcdcField::Said(sample_said(0x77)?)))?;
    assert!(matches!(
        SeloDesignatedAliasesAcdc::from_acdc(&compacted_rules),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let missing_registry = reserialize_without_registry(&valid_public)?;
    assert!(matches!(
        SeloDesignatedAliasesAcdc::from_acdc(&missing_registry),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let omitted_terms_rules = DESIGNATED_ALIASES_PUBLIC_RULES_JSON.replacen(
        r#","termsOfUse":{"l":"Designated aliases of the AID must only be used in a manner consistent with the expressed intent of the AID controller."}"#,
        "",
        1,
    );
    let omitted_terms_acdc = decode_acdc(
        &AcdcBuilder::with_schema_said(
            public_options.issuer,
            parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
        )
        .registry(public_options.registry_said)
        .untargeted_attributes(
            r#"{"dt":"2026-01-15T12:00:00Z","ids":["did:webs:acme.example:id:EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"]}"#,
        )?
        .rules_json(&omitted_terms_rules)?
        .build()?,
    )?;
    assert!(matches!(
        SeloDesignatedAliasesAcdc::from_acdc(&omitted_terms_acdc),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let private_options = AcdcMintOptions {
        issuer: sample_self_addressing_aid(0x78)?,
        registry_said: sample_said(0x79)?,
        top_nonce: Some(sample_nonce(0x7A)?),
        subject_nonce: Some(sample_nonce(0x7B)?),
        disclosure: AcdcDisclosure::Full,
    };
    let valid_private = decode_acdc(
        &SeloDesignatedAliasesAcdc {
            visibility: DesignatedAliasesVisibility::Private,
            subject_aid: None,
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            ids: vec![alias],
        }
        .build_acdc(&private_options)?,
    )?;

    let altered_typo_rules =
        DESIGNATED_ALIASES_PRIVATE_RULES_JSON.replacen("assertioin", "assertion", 1);
    let altered_private_acdc = decode_acdc(
        &AcdcBuilder::with_schema_said(
            private_options.issuer,
            parse_said(DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID)?,
        )
        .nonce(sample_nonce(0x7A)?)
        .subject_nonce(sample_nonce(0x7B)?)
        .registry(private_options.registry_said)
        .untargeted_attributes(
            r#"{"dt":"2026-01-15T12:00:00Z","ids":["did:webs:acme.example:id:EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"]}"#,
        )?
        .rules_json(&altered_typo_rules)?
        .build()?,
    )?;
    assert!(matches!(
        SeloDesignatedAliasesAcdc::from_acdc(&altered_private_acdc),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let non_cesr_subject_u = private_aliases_with_non_cesr_subject_nonce(&valid_private)?;
    assert!(matches!(
        SeloDesignatedAliasesAcdc::from_acdc(&non_cesr_subject_u),
        Err(SchemaCodecError::MalformedAttributes)
    ));
    Ok(())
}

fn assert_selo_native_rejects_missing_registry_and_unexpected_rules<T, F>(
    valid_acdc: &Acdc<'static>,
    injected_rules: &AcdcField<'static, SadBlock<'static>>,
    decode_fn: F,
) -> TestOutcome
where
    T: core::fmt::Debug,
    F: Fn(&Acdc<'_>) -> Result<T, SchemaCodecError>,
{
    let no_registry = reserialize_without_registry(valid_acdc)?;
    assert!(matches!(
        decode_fn(&no_registry),
        Err(SchemaCodecError::MalformedAttributes)
    ));
    let with_expanded_rules = reserialize_with_rules(valid_acdc, Some(injected_rules.clone()))?;
    assert!(matches!(
        decode_fn(&with_expanded_rules),
        Err(SchemaCodecError::MalformedAttributes)
    ));
    let with_compacted_rules =
        reserialize_with_rules(valid_acdc, Some(AcdcField::Said(sample_said(0x88)?)))?;
    assert!(matches!(
        decode_fn(&with_compacted_rules),
        Err(SchemaCodecError::MalformedAttributes)
    ));
    Ok(())
}

#[test]
fn agy_m1_all_five_selo_native_from_acdc_codecs_reject_unexpected_rules_or_missing_registry()
-> TestOutcome {
    let options = default_mint_options(0x7C)?;
    let subject_aid = sample_self_addressing_aid(0x7D)?;
    let sample_rules_source = decode_acdc(
        &SeloDesignatedAliasesAcdc {
            visibility: DesignatedAliasesVisibility::Public,
            subject_aid: None,
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            ids: vec![
                "did:webs:acme.example:id:EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao".to_owned(),
            ],
        }
        .build_acdc(&options)?,
    )?;
    let injected_rules = sample_rules_source
        .rules()
        .cloned()
        .ok_or("expected rules block on valid DesignatedAliasesPublic")?;

    let org = decode_acdc(
        &SeloOrganizationAcdc {
            subject_aid: subject_aid.clone(),
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            org_slug: "acme".to_owned(),
            display_name: "Acme".to_owned(),
            primary_domain: "acme.example".to_owned(),
        }
        .build_acdc(&options)?,
    )?;
    assert_selo_native_rejects_missing_registry_and_unexpected_rules(
        &org,
        &injected_rules,
        SeloOrganizationAcdc::from_acdc,
    )?;

    let role = decode_acdc(
        &SeloOrgRoleAcdc {
            subject_aid: subject_aid.clone(),
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            org_aid: sample_self_addressing_aid(0x7E)?,
            role_kind: OrgRoleKind::OfficialOrganizationalRole,
            role_slugs: vec!["admin".to_owned()],
            workspace_scope: None,
            org_credential_said: sample_said(0x7F)?,
            edge_operator: EdgeOperator::I2I,
        }
        .build_acdc(&options)?,
    )?;
    assert_selo_native_rejects_missing_registry_and_unexpected_rules(
        &role,
        &injected_rules,
        SeloOrgRoleAcdc::from_acdc,
    )?;

    let grant = decode_acdc(
        &SeloCapabilityGrantAcdc {
            subject_aid: subject_aid.clone(),
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            caveats: multi_dimension_caveats()?,
            authority_edge: None,
        }
        .build_acdc(&options)?,
    )?;
    assert_selo_native_rejects_missing_registry_and_unexpected_rules(
        &grant,
        &injected_rules,
        SeloCapabilityGrantAcdc::from_acdc,
    )?;

    let oauth = decode_acdc(
        &SeloOAuthClientAcdc {
            subject_aid: subject_aid.clone(),
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            client_id: "acme-cli".to_owned(),
            redirect_uris: vec!["https://acme.example/cb".to_owned()],
            token_binding: ClientTokenBindingPolicy::DpopRequired,
            grant_types: vec!["authorization_code".to_owned()],
        }
        .build_acdc(&options)?,
    )?;
    assert_selo_native_rejects_missing_registry_and_unexpected_rules(
        &oauth,
        &injected_rules,
        SeloOAuthClientAcdc::from_acdc,
    )?;

    let idp = decode_acdc(
        &SeloIdpBridgeAttestationAcdc {
            subject_aid,
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            issuer_origin: "https://idp.acme.example".to_owned(),
            salted_subject_hash_b3: sample_said(0x80)?,
            verified_at: SAMPLE_VERIFIED_AT.to_owned(),
            expires_at: SAMPLE_EXPIRES_AT.to_owned(),
        }
        .build_acdc(&options)?,
    )?;
    assert_selo_native_rejects_missing_registry_and_unexpected_rules(
        &idp,
        &injected_rules,
        SeloIdpBridgeAttestationAcdc::from_acdc,
    )?;
    Ok(())
}

// ============================================================================
// 5. Mutation-Killing Guards (`designated_aliases`, `edges`, `idp_bridge`)
// ============================================================================

fn empty_nonce() -> Result<Noncer<'static>, Box<dyn Error>> {
    let matter = MatterBuilder::new()
        .with_code(NoncerCode::Empty)
        .with_raw(Cow::<[u8]>::Borrowed(&[]))?
        .build()?;
    Ok(matter)
}

fn non_blake3_said(code: DigestCode, seed: u8) -> Result<Said<'static>, Box<dyn Error>> {
    let matter = MatterBuilder::new()
        .with_code(code)
        .with_raw(Cow::<[u8]>::Owned(vec![seed; 32]))?
        .build()?;
    Ok(Said::from_matter(matter))
}

fn reserialize_with_top_nonce(
    base: &Acdc<'static>,
    nonce: Option<Noncer<'static>>,
) -> Result<Acdc<'static>, Box<dyn Error>> {
    let mutated = Acdc::new(AcdcFields {
        said: base.said().clone(),
        nonce,
        issuer: base.issuer().clone(),
        registry: base.registry().cloned(),
        schema: base.schema().clone(),
        attributes: base.attribute_alternate().cloned(),
        edges: base.edges().cloned(),
        rules: base.rules().cloned(),
    })
    .serialize()?;
    Ok(decode_acdc(&mutated)?)
}

fn saidified_custom_section(
    body_with_placeholder_d: String,
) -> Result<SadBlock<'static>, Box<dyn Error>> {
    let mut bytes = body_with_placeholder_d.into_bytes();
    SadCodes::from_pairs(&[("d", DigestCode::Blake3_256)])?.saidify(&mut bytes)?;
    Ok(SadBlock::verbatim(Cow::Owned(String::from_utf8(bytes)?)))
}

#[test]
fn designated_aliases_public_rejects_nonces_and_metadata_disclosure() -> TestOutcome {
    let alias = "did:webs:acme.example:id:EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao".to_owned();
    let public_aliases = SeloDesignatedAliasesAcdc {
        visibility: DesignatedAliasesVisibility::Public,
        subject_aid: None,
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        ids: vec![alias],
    };

    let mut public_with_top = default_mint_options(0x81)?;
    public_with_top.top_nonce = Some(sample_nonce(0x82)?);
    assert!(matches!(
        public_aliases.build_acdc(&public_with_top),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let mut public_with_subject = default_mint_options(0x81)?;
    public_with_subject.subject_nonce = Some(sample_nonce(0x83)?);
    assert!(matches!(
        public_aliases.build_acdc(&public_with_subject),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let public_metadata = mint_options_with_disclosure(0x81, AcdcDisclosure::Metadata)?;
    assert!(matches!(
        public_aliases.build_acdc(&public_metadata),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let valid_public = decode_acdc(&public_aliases.build_acdc(&default_mint_options(0x81)?)?)?;
    let public_forged_top = reserialize_with_top_nonce(&valid_public, Some(sample_nonce(0x84)?))?;
    assert!(matches!(
        SeloDesignatedAliasesAcdc::from_acdc(&public_forged_top),
        Err(SchemaCodecError::MalformedAttributes)
    ));
    Ok(())
}

#[test]
fn designated_aliases_private_requires_non_empty_salt_nonces_on_mint_and_read() -> TestOutcome {
    let alias = "did:webs:acme.example:id:EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao".to_owned();
    let private_aliases = SeloDesignatedAliasesAcdc {
        visibility: DesignatedAliasesVisibility::Private,
        subject_aid: None,
        issued_at: SAMPLE_ISSUED_AT.to_owned(),
        ids: vec![alias],
    };

    let mut private_missing_top = default_mint_options(0x85)?;
    private_missing_top.subject_nonce = Some(sample_nonce(0x86)?);
    assert!(matches!(
        private_aliases.build_acdc(&private_missing_top),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let mut private_missing_subject = default_mint_options(0x85)?;
    private_missing_subject.top_nonce = Some(sample_nonce(0x86)?);
    assert!(matches!(
        private_aliases.build_acdc(&private_missing_subject),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let mut private_empty_top = default_mint_options(0x85)?;
    private_empty_top.top_nonce = Some(empty_nonce()?);
    private_empty_top.subject_nonce = Some(sample_nonce(0x86)?);
    assert!(matches!(
        private_aliases.build_acdc(&private_empty_top),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let mut private_empty_subject = default_mint_options(0x85)?;
    private_empty_subject.top_nonce = Some(sample_nonce(0x86)?);
    private_empty_subject.subject_nonce = Some(empty_nonce()?);
    assert!(matches!(
        private_aliases.build_acdc(&private_empty_subject),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let mut valid_private_opts = default_mint_options(0x85)?;
    valid_private_opts.top_nonce = Some(sample_nonce(0x86)?);
    valid_private_opts.subject_nonce = Some(sample_nonce(0x87)?);
    let valid_private = decode_acdc(&private_aliases.build_acdc(&valid_private_opts)?)?;

    let private_without_top = reserialize_with_top_nonce(&valid_private, None)?;
    assert!(matches!(
        SeloDesignatedAliasesAcdc::from_acdc(&private_without_top),
        Err(SchemaCodecError::MalformedAttributes)
    ));

    let private_with_empty_top = reserialize_with_top_nonce(&valid_private, Some(empty_nonce()?))?;
    assert!(matches!(
        SeloDesignatedAliasesAcdc::from_acdc(&private_with_empty_top),
        Err(SchemaCodecError::MalformedAttributes)
    ));
    Ok(())
}

#[test]
fn edges_from_acdc_rejects_unknown_extra_members_at_section_and_edge_levels() -> TestOutcome {
    let options = default_mint_options(0x89)?;
    let org_cred_said = sample_said(0x8A)?;
    let valid_role = decode_acdc(
        &SeloOrgRoleAcdc {
            subject_aid: sample_self_addressing_aid(0x8B)?,
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            org_aid: sample_self_addressing_aid(0x8C)?,
            role_kind: OrgRoleKind::OfficialOrganizationalRole,
            role_slugs: vec!["admin".to_owned()],
            workspace_scope: None,
            org_credential_said: org_cred_said.clone(),
            edge_operator: EdgeOperator::I2I,
        }
        .build_acdc(&options)?,
    )?;

    let placeholder = "############################################";
    let org_node = org_cred_said.to_qb64();
    let section_extra_block = saidified_custom_section(format!(
        r#"{{"d":"{placeholder}","org":{{"n":"{org_node}","s":"{SELO_ORGANIZATION_SCHEMA_SAID}","o":"I2I"}},"extra":"unexpected"}}"#
    ))?;
    let role_with_section_extra = decode_acdc(
        &Acdc::new(AcdcFields {
            said: valid_role.said().clone(),
            nonce: valid_role.nonce().cloned(),
            issuer: valid_role.issuer().clone(),
            registry: valid_role.registry().cloned(),
            schema: valid_role.schema().clone(),
            attributes: valid_role.attribute_alternate().cloned(),
            edges: Some(AcdcField::Block(section_extra_block)),
            rules: None,
        })
        .serialize()?,
    )?;
    assert!(matches!(
        SeloOrgRoleAcdc::from_acdc(&role_with_section_extra),
        Err(SchemaCodecError::MalformedEdges)
    ));

    let inner_extra_block = saidified_custom_section(format!(
        r#"{{"d":"{placeholder}","org":{{"n":"{org_node}","s":"{SELO_ORGANIZATION_SCHEMA_SAID}","o":"I2I","extra":"unexpected"}}}}"#
    ))?;
    let role_with_inner_extra = decode_acdc(
        &Acdc::new(AcdcFields {
            said: valid_role.said().clone(),
            nonce: valid_role.nonce().cloned(),
            issuer: valid_role.issuer().clone(),
            registry: valid_role.registry().cloned(),
            schema: valid_role.schema().clone(),
            attributes: valid_role.attribute_alternate().cloned(),
            edges: Some(AcdcField::Block(inner_extra_block)),
            rules: None,
        })
        .serialize()?,
    )?;
    assert!(matches!(
        SeloOrgRoleAcdc::from_acdc(&role_with_inner_extra),
        Err(SchemaCodecError::MalformedEdges)
    ));
    Ok(())
}

#[test]
fn idp_bridge_attestation_rejects_non_blake3_256_subject_hash_digests() -> TestOutcome {
    let options = default_mint_options(0x8D)?;
    let subject_aid = sample_self_addressing_aid(0x8E)?;

    for non_blake3_code in [DigestCode::Blake2b_256, DigestCode::SHA2_256] {
        let wrong_digest = non_blake3_said(non_blake3_code, 0x8F)?;
        assert_eq!(wrong_digest.to_qb64().len(), 44);

        let candidate = SeloIdpBridgeAttestationAcdc {
            subject_aid: subject_aid.clone(),
            issued_at: SAMPLE_ISSUED_AT.to_owned(),
            issuer_origin: "https://idp.acme.example".to_owned(),
            salted_subject_hash_b3: wrong_digest.clone(),
            verified_at: SAMPLE_VERIFIED_AT.to_owned(),
            expires_at: SAMPLE_EXPIRES_AT.to_owned(),
        };
        assert!(matches!(
            candidate.build_acdc(&options),
            Err(SchemaCodecError::MalformedAttributes)
        ));

        let wrong_qb64 = wrong_digest.to_qb64();
        let raw_attrs = format!(
            r#"{{"dt":"{SAMPLE_ISSUED_AT}","issuer_origin":"https://idp.acme.example","salted_subject_hash_b3":"{wrong_qb64}","verified_at":"{SAMPLE_VERIFIED_AT}","expires_at":"{SAMPLE_EXPIRES_AT}"}}"#
        );
        let raw_acdc = decode_acdc(
            &AcdcBuilder::with_schema_said(
                options.issuer.clone(),
                parse_said(SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID)?,
            )
            .registry(options.registry_said.clone())
            .targeted_attributes(subject_aid.clone(), Some(&raw_attrs))?
            .build()?,
        )?;
        assert!(matches!(
            SeloIdpBridgeAttestationAcdc::from_acdc(&raw_acdc),
            Err(SchemaCodecError::MalformedAttributes)
        ));
    }
    Ok(())
}
