//! Wave S4-A Red-Team adversarial, structural, and property-based verification suite for
//! `selo-verify`:
//!
//! 1. `VerificationPolicy::gleif_vlei()`, `TrustedRootSet::gleif_production()`, and `B3`
//!    delegator KEL anchor enforcement on pinned delegated roots.
//! 2. `CaveatSet` bounded meet semilattice (`meet` idempotence, commutativity, associativity,
//!    and `evaluate` biconditional soundness across 4,096 `proptest` triples), anti-traversal
//!    `ResourcePrefix`, normal-form collections, key-union `CeilingSet` merge, wire codec, and
//!    `verify_edge_attenuation`.
//! 3. `Verifier::verify_authorization_chain`: 4-hop GLEIF vLEI chain with omitted `"o"` (`B2`)
//!    into an attenuated `SeloCapabilityGrantAcdc` `Di2I` diamond leaf, `B1` QVI-forgery attack,
//!    non-vacuous root authority rejections, `I2I`/`Di2I` caveat-stripping & diamond-widening
//!    rejections, V1 + blindable TEL revocations (including KEL-sealed revocation-withholding
//!    attacks), and shared presentation `SignatureBudget`.
//! 4. `Verifier::verify_dossier`: 10-edge (`> MAX_EDGES_PER_ACDC`) untargeted `ToIP` Dossier
//!    combining V1 TEL, blindable TEL (`upd` + blinded `bup` opening), and KEL-sealed
//!    unregistered nodes; `H2` unanchored unregistered node attacks; `M1` `AtReferenceTime`
//!    temporal anchor & historical revocation horizons; `EvidentumFreshnessRule`; and
//!    authenticated `DossierDerivative::{Citation, TokenBinding}`.
//! 5. `Verifier::verify_did_webs_bundle`: `DidWebsUri` path policies & port/traversal parsing;
//!    single-sig & 2-of-3 multisig (`ConditionalProof2022` `#<aid>`) `did.json` + Universal
//!    Resolver envelope + `Public`/`Private` `DesignatedAliases`; TEL revocation & `alsoKnownAs`
//!    tampering rejections; `M5` `#<key_qb64>`, `controller`, and JWK checks; and `M4`
//!    non-rotatable inception (`sn 0`, `n = []` -> `Active`) vs rotated empty-next deactivation
//!    (`sn == 1`, `n = []` -> `Deactivated`).

use std::borrow::Cow;
use std::collections::BTreeSet;

use cesr::core::counter::CounterCodeV1;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode, NumberCode, VerKeyCode};
use cesr::core::primitives::{Labeler, Noncer, Number};
use cesr::crypto::{Ed25519, KeyPair, PublicJwk, Salt, digest};
use cesr_stream::encode::EncodeCount;
use cesr_stream::group::{
    BlindedStateQuadruple, BlindedStateQuadruples, BoundStateSextuple, BoundStateSextuples,
    ControllerIdxSigs, WitnessIdxSigs,
};
use keri::{CredentialError, CredentialVerificationError, UtcTimestamp};
use keri_codec::{
    AcdcBuilder, BackedIssueBuilder, BackedRevokeBuilder, BlidCommitment,
    BlindableRegistryInceptionBuilder, BlindedStateUpdateBuilder, BlindingSalt,
    BoundStateUpdateBuilder, CredentialSchema, DelegatedInceptionBuilder, EdgeRule, Exn, ExnDraft,
    ExnEmbeds, ExnRevision, InceptionBuilder, InteractionBuilder, IssueBuilder, JsonLimits,
    JsonObjectView, RegistryInceptionBuilder, RevokeBuilder, RotationBuilder, SaidPinnedSchema,
    Serialize, SerializedAcdc, SerializedBlindableEvent, SerializedEvent, TelSource,
};
use keri_events::{
    BasicPrefix, BlidAttributeBlock, ConfigTrait, Digest, Identifier, InceptionEvent,
    InceptionFields, KeyStateBinding, Said, Seal, SigningThreshold, ThresholdForm, Toad,
    TransactionDisclosure, TransactionState, VerifyingKey, Weight, WeightedThreshold,
};
use proptest::collection::vec as prop_vec;
use proptest::prelude::{ProptestConfig, Strategy, any, prop_assert_eq, proptest};
use selo_verify::{
    AcdcVerifyError, AlteredDesignatedAliasesRules, AttenuationViolation, AudienceScope,
    AudienceSet, AuthorizationPresentation, AuthorizationQuery, BlindedOpeningError, CaveatCore,
    CaveatDecodeError, CaveatDenial, CaveatSet, CeilingSet, CeilingSpend, CustomSchemaPolicy,
    DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID, DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID,
    DesignatedAliasesRules, DidLifecycleStatus, DidWebsPathPolicy, DidWebsUri, DidWebsVerifyError,
    DossierDerivative, DossierHorizon, DossierOutcome, DossierPresentation, DossierVerifyError,
    EdgeOperator, EvidentumFreshnessRule, GLEIF_ECR_AUTH_SCHEMA_SAID, GLEIF_ECR_SCHEMA_SAID,
    GLEIF_EXTERNAL_ROOT_AID, GLEIF_INTERNAL_ROOT_AID, GLEIF_IXBRL_ATTESTATION_SCHEMA_SAID,
    GLEIF_LEGAL_ENTITY_SCHEMA_SAID, GLEIF_OOR_AUTH_SCHEMA_SAID, GLEIF_OOR_SCHEMA_SAID,
    GLEIF_QVI_SCHEMA_SAID, IndeterminateReason, MAX_CAVEAT_AUDIENCES, MAX_CAVEAT_CEILINGS,
    MAX_CAVEAT_PREFIXES, MAX_EDGES_PER_ACDC, NumericCeiling, OpBitmask, PrefixRelation, PrefixSet,
    ResourcePrefix, ResourceScope, SELO_CAPABILITY_GRANT_SCHEMA_SAID,
    SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID, SELO_OAUTH_CLIENT_SCHEMA_SAID,
    SELO_ORG_ROLE_SCHEMA_SAID, SELO_ORGANIZATION_SCHEMA_SAID, TrustedRootSet, VerificationPolicy,
    VerifiedKel, Verifier, VerifyError, verify_edge_attenuation,
};
use serde_json::{Map, Value, json};

type TestError = Box<dyn std::error::Error>;
type TestOutcome = Result<(), TestError>;

const T_2026_10_01: &str = "2026-10-01T00:00:00.000000+00:00";
const T_2026_10_02: &str = "2026-10-02T00:00:00.000000+00:00";
const T_2026_10_05: &str = "2026-10-05T00:00:00.000000+00:00";
const T_2026_10_08: &str = "2026-10-08T00:00:00.000000+00:00";
const T_2026_10_09: &str = "2026-10-09T00:00:00.000000+00:00";
const T_2026_10_10: &str = "2026-10-10T00:00:00.000000+00:00";

const SAMPLE_LEI_QVI: &str = "5493001KJTIIGC8Y1R12";
const SAMPLE_LEI_ENTITY: &str = "254900OPPU84GM83MG36";

const VLEI_RULES_JSON: &str = concat!(
    r#"{"d":"","usageDisclaimer":{"l":"Usage of a valid, unexpired, and non-revoked vLEI Credential, as defined in the associated Ecosystem Governance Framework, does not assert that the Legal Entity is trustworthy, honest, reputable in its business dealings, safe to do business with, or compliant with any laws or that an implied or expressly intended purpose will be fulfilled."},"#,
    r#""issuanceDisclaimer":{"l":"All information in a valid, unexpired, and non-revoked vLEI Credential, as defined in the associated Ecosystem Governance Framework, is accurate as of the date the validation process was complete. The vLEI Credential has been issued to the legal entity or person named in the vLEI Credential as the subject; and the qualified vLEI Issuer exercised reasonable care to perform the validation process set forth in the vLEI Ecosystem Governance Framework."}}"#,
);

const DESIGNATED_ALIASES_PUBLIC_RULES_JSON: &str = concat!(
    r#"{"d":"","aliasDesignation":{"l":"The issuer of this ACDC designates the identifiers in the ids field as the only allowed namespaced aliases of the issuer's AID."},"#,
    r#""usageDisclaimer":{"l":"This attestation only asserts designated aliases of the controller of the AID, that the AID controlled namespaced alias has been designated by the controller. It does not assert that the controller of this AID has control over the infrastructure or anything else related to the namespace other than the included AID."},"#,
    r#""issuanceDisclaimer":{"l":"All information in a valid and non-revoked alias designation assertion is accurate as of the date specified."},"#,
    r#""termsOfUse":{"l":"Designated aliases of the AID must only be used in a manner consistent with the expressed intent of the AID controller."}}"#,
);

const DESIGNATED_ALIASES_PRIVATE_RULES_JSON: &str = concat!(
    r#"{"d":"","aliasDesignation":{"l":"The issuer of this ACDC designates the identifiers in the ids field as the only allowed namespaced aliases of the issuer's AID."},"#,
    r#""usageDisclaimer":{"l":"This attestation only asserts designated aliases of the controller of the AID, that the AID controlled namespaced alias has been designated by the controller. It does not assert that the controller of this AID has control over the infrastructure or anything else related to the namespace other than the included AID."},"#,
    r#""issuanceDisclaimer":{"l":"All information in a valid and non-revoked alias designation assertion is accurate as of the date specified."},"#,
    r#""privacyDisclaimer":{"l":"This assertioin has been blinded with the UUID field, making this exchange of designated aliases private. Therefore, the assertion should be used in a privacy-preserving manner and the information should not be shared with any other party."},"#,
    r#""termsOfUse":{"l":"Designated aliases of the AID must only be used in a manner consistent with the expressed intent of the AID controller."}}"#,
);

// ---------------------------------------------------------------------------
// Cryptographic KEL, Witness, V1/Blindable TEL, and ACDC Test Fixtures
// ---------------------------------------------------------------------------

struct KeySlot {
    pair: KeyPair<Ed25519>,
    verifying: VerifyingKey<'static>,
    next_digest: Digest<'static>,
}

struct WitnessNode {
    pair: KeyPair<Ed25519>,
    prefix: BasicPrefix<'static>,
}

struct ThreeWitnessPool {
    nodes: [WitnessNode; 3],
}

impl ThreeWitnessPool {
    fn generate() -> Result<Self, TestError> {
        Ok(Self {
            nodes: [
                generate_witness()?,
                generate_witness()?,
                generate_witness()?,
            ],
        })
    }

    fn prefixes(&self) -> Vec<BasicPrefix<'static>> {
        self.nodes.iter().map(|w| w.prefix.clone()).collect()
    }

    fn indexed_signers(&self) -> [(u32, &KeyPair<Ed25519>); 3] {
        [
            (0, &self.nodes[0].pair),
            (1, &self.nodes[1].pair),
            (2, &self.nodes[2].pair),
        ]
    }
}

struct KelAnchorCoordinate {
    sn: u16,
    said: Said<'static>,
}

struct IssuedV1Registry {
    registry_said: Said<'static>,
    vcp_frame: Vec<u8>,
}

struct AnchoredV1Issuance {
    iss_event: SerializedEvent,
    iss_frame: Vec<u8>,
}

struct ControlledLedger {
    aid: Identifier<'static>,
    current: KeySlot,
    frames: Vec<Vec<u8>>,
    latest_said: Said<'static>,
    latest_sn: u128,
}

impl ControlledLedger {
    fn incept_witnessed(pool: &ThreeWitnessPool) -> Result<Self, TestError> {
        let current = generate_key()?;
        let next = generate_key()?;
        let icp = InceptionBuilder::new()
            .keys(vec![current.verifying.clone()])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![next.next_digest])
            .next_threshold(SigningThreshold::Simple(1))
            .witnesses(pool.prefixes())
            .witness_threshold(3)
            .build()?;
        let aid = icp.identifier().ok_or("missing inception identifier")?;
        let latest_said = icp.said().clone();
        let frame = sign_kel_frame(&icp, &[(0, &current.pair)], &pool.indexed_signers())?;
        Ok(Self {
            aid,
            current,
            frames: vec![frame],
            latest_said,
            latest_sn: 0,
        })
    }

    fn incept_unwitnessed() -> Result<Self, TestError> {
        let current = generate_key()?;
        let next = generate_key()?;
        let icp = InceptionBuilder::new()
            .keys(vec![current.verifying.clone()])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![next.next_digest])
            .next_threshold(SigningThreshold::Simple(1))
            .build()?;
        let aid = icp.identifier().ok_or("missing inception identifier")?;
        let latest_said = icp.said().clone();
        let frame = sign_kel_frame(&icp, &[(0, &current.pair)], &[])?;
        Ok(Self {
            aid,
            current,
            frames: vec![frame],
            latest_said,
            latest_sn: 0,
        })
    }

    fn incept_delegated_witnessed(
        delegator: &mut Self,
        pool: &ThreeWitnessPool,
    ) -> Result<Self, TestError> {
        let current = generate_key()?;
        let next = generate_key()?;
        let dip = DelegatedInceptionBuilder::new(delegator.aid.clone())
            .keys(vec![current.verifying.clone()])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![next.next_digest])
            .next_threshold(SigningThreshold::Simple(1))
            .witnesses(pool.prefixes())
            .witness_threshold(3)
            .build()?;
        let aid = dip
            .identifier()
            .ok_or("missing delegated inception identifier")?;
        let dip_seal = Seal::Event {
            i: aid.clone(),
            s: Number::new(0),
            d: dip.said().clone(),
        };
        delegator.append_interaction(vec![dip_seal], Some(pool))?;
        let latest_said = dip.said().clone();
        let frame = sign_kel_frame(&dip, &[(0, &current.pair)], &pool.indexed_signers())?;
        Ok(Self {
            aid,
            current,
            frames: vec![frame],
            latest_said,
            latest_sn: 0,
        })
    }

    fn incept_delegated_unwitnessed(delegator: &mut Self) -> Result<Self, TestError> {
        let current = generate_key()?;
        let next = generate_key()?;
        let dip = DelegatedInceptionBuilder::new(delegator.aid.clone())
            .keys(vec![current.verifying.clone()])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![next.next_digest])
            .next_threshold(SigningThreshold::Simple(1))
            .build()?;
        let aid = dip
            .identifier()
            .ok_or("missing delegated inception identifier")?;
        let dip_seal = Seal::Event {
            i: aid.clone(),
            s: Number::new(0),
            d: dip.said().clone(),
        };
        delegator.append_interaction(vec![dip_seal], None)?;
        let latest_said = dip.said().clone();
        let frame = sign_kel_frame(&dip, &[(0, &current.pair)], &[])?;
        Ok(Self {
            aid,
            current,
            frames: vec![frame],
            latest_said,
            latest_sn: 0,
        })
    }

    fn append_interaction(
        &mut self,
        seals: Vec<Seal<'static>>,
        pool: Option<&ThreeWitnessPool>,
    ) -> Result<KelAnchorCoordinate, TestError> {
        let next_sn = self.latest_sn + 1;
        let ixn = InteractionBuilder::new()
            .prefix(self.aid.clone())
            .prior_event_said(self.latest_said.clone())
            .sn(next_sn)
            .anchors(seals)
            .build()?;
        let said = ixn.said().clone();
        let frame = match pool {
            Some(wits) => {
                sign_kel_frame(&ixn, &[(0, &self.current.pair)], &wits.indexed_signers())?
            }
            None => sign_kel_frame(&ixn, &[(0, &self.current.pair)], &[])?,
        };
        self.frames.push(frame);
        self.latest_said = said.clone();
        self.latest_sn = next_sn;
        Ok(KelAnchorCoordinate {
            sn: u16::try_from(next_sn)?,
            said,
        })
    }

    fn stream_bytes(&self) -> Vec<u8> {
        self.frames.concat()
    }

    fn issue_v1_registry(
        &mut self,
        nonce_seed: u8,
        pool: Option<&ThreeWitnessPool>,
    ) -> Result<IssuedV1Registry, TestError> {
        let vcp = RegistryInceptionBuilder::new(self.aid.clone(), salt_nonce(nonce_seed)?)
            .config(vec![ConfigTrait::NoBackers])
            .build()?;
        let registry_said = vcp.said().clone();
        let seal = registry_event_seal(&registry_said, 0, vcp.said());
        let anchor = self.append_interaction(vec![seal], pool)?;
        let vcp_frame = v1_tel_source_frame(&vcp, anchor.sn, &anchor.said)?;
        Ok(IssuedV1Registry {
            registry_said,
            vcp_frame,
        })
    }

    fn anchor_v1_issuance(
        &mut self,
        registry_said: &Said<'static>,
        credential_said: &Said<'static>,
        issued_at: &str,
        pool: Option<&ThreeWitnessPool>,
    ) -> Result<AnchoredV1Issuance, TestError> {
        let iss_event = IssueBuilder::new(
            credential_said.clone(),
            registry_said.clone(),
            issued_at.to_owned(),
        )
        .build()?;
        let seal = registry_event_seal(credential_said, 0, iss_event.said());
        let anchor = self.append_interaction(vec![seal], pool)?;
        let iss_frame = v1_tel_source_frame(&iss_event, anchor.sn, &anchor.said)?;
        Ok(AnchoredV1Issuance {
            iss_event,
            iss_frame,
        })
    }

    fn anchor_v1_revocation(
        &mut self,
        registry_said: &Said<'static>,
        credential_said: &Said<'static>,
        iss_said: &Said<'static>,
        revoked_at: &str,
        pool: Option<&ThreeWitnessPool>,
    ) -> Result<Vec<u8>, TestError> {
        let rev = RevokeBuilder::new(
            credential_said.clone(),
            registry_said.clone(),
            iss_said.clone(),
            revoked_at.to_owned(),
        )
        .build()?;
        let seal = registry_event_seal(credential_said, 1, rev.said());
        let anchor = self.append_interaction(vec![seal], pool)?;
        v1_tel_source_frame(&rev, anchor.sn, &anchor.said)
    }

    fn sign_blindable_frame(
        &self,
        event: &SerializedBlindableEvent,
        anchor: &KelAnchorCoordinate,
    ) -> Result<Vec<u8>, TestError> {
        let sig = self
            .current
            .pair
            .sign_indexed(event.as_bytes(), 0, IndexMode::Both)?;
        let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
        let src = TelSource::new(Number::new(u128::from(anchor.sn)), anchor.said.clone());
        Ok(event.frame_v2(Some(&src), Some(&sigs), None, None, None)?)
    }
}

fn generate_key() -> Result<KeySlot, TestError> {
    let pair = KeyPair::<Ed25519>::generate()?;
    let verifying = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
    let next_digest = Digest::from_matter(digest(DigestCode::Blake3_512, &verifying.to_qb64b())?);
    Ok(KeySlot {
        pair,
        verifying,
        next_digest,
    })
}

fn generate_witness() -> Result<WitnessNode, TestError> {
    let pair = KeyPair::<Ed25519>::generate()?;
    let prefix = BasicPrefix::from_matter(pair.verfer(VerKeyCode::Ed25519N)?.into_static());
    Ok(WitnessNode { pair, prefix })
}

fn sign_kel_frame(
    event: &SerializedEvent,
    controllers: &[(u32, &KeyPair<Ed25519>)],
    witnesses: &[(u32, &KeyPair<Ed25519>)],
) -> Result<Vec<u8>, TestError> {
    let mut sigs = Vec::with_capacity(controllers.len());
    for &(idx, key) in controllers {
        sigs.push(key.sign_indexed(event.as_bytes(), idx, IndexMode::Both)?);
    }
    let controller_group = ControllerIdxSigs::from_indexed_signatures(&sigs)?;
    if witnesses.is_empty() {
        return Ok(event.frame_v1(&controller_group, None)?);
    }
    let mut wigs = Vec::with_capacity(witnesses.len());
    for &(idx, wit) in witnesses {
        wigs.push(wit.sign_indexed(event.as_bytes(), idx, IndexMode::CurrentOnly)?);
    }
    let witness_group = WitnessIdxSigs::from_indexed_signatures(&wigs)?;
    Ok(event.frame_v1(&controller_group, Some(&witness_group))?)
}

fn salt_nonce(seed: u8) -> Result<Noncer<'static>, TestError> {
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Salt128)
        .with_raw(Cow::<[u8]>::Owned(vec![seed; 16]))?
        .build()?)
}

fn parse_said(qb64: &str) -> Result<Said<'static>, TestError> {
    Ok(Said::from_matter(
        MatterBuilder::new()
            .from_qualified_base64(qb64.as_bytes().to_vec())?
            .narrow()?,
    ))
}

fn parse_identifier(qb64: &str) -> Result<Identifier<'static>, TestError> {
    let matter = MatterBuilder::new().from_qualified_base64(qb64.as_bytes().to_vec())?;
    if let Ok(verkey) = matter.clone().narrow::<VerKeyCode>() {
        return Ok(Identifier::Basic(BasicPrefix::from_matter(
            verkey.into_static(),
        )));
    }
    Ok(Identifier::SelfAddressing(Said::from_matter(
        matter.narrow::<DigestCode>()?.into_static(),
    )))
}

fn synthetic_identifier(seed: u8) -> Result<Identifier<'static>, TestError> {
    let matter = MatterBuilder::new()
        .with_code(DigestCode::Blake3_256)
        .with_raw(Cow::<[u8]>::Owned(vec![seed; 32]))?
        .build()?;
    Ok(Identifier::SelfAddressing(Said::from_matter(matter)))
}

fn synthetic_said(tag: &[u8]) -> Result<Said<'static>, TestError> {
    Ok(Said::from_matter(digest(DigestCode::Blake3_256, tag)?))
}

fn identifier_qb64(id: &Identifier<'_>) -> String {
    match id {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

fn registry_event_seal(
    identifier: &Said<'static>,
    sn: u128,
    event_said: &Said<'static>,
) -> Seal<'static> {
    Seal::Event {
        i: Identifier::SelfAddressing(identifier.clone()),
        s: Number::new(sn),
        d: event_said.clone(),
    }
}

fn v1_tel_source_frame(
    event: &SerializedEvent,
    anchor_sn: u16,
    anchor_said: &Said<'_>,
) -> Result<Vec<u8>, TestError> {
    let seqner = MatterBuilder::new()
        .with_code(NumberCode::Short)
        .with_raw(anchor_sn.to_be_bytes().to_vec())?
        .build()?;
    let mut couple = CounterCodeV1::SealSourceCouples.encode_count_auto(1)?;
    couple.extend_from_slice(&seqner.to_qb64b());
    couple.extend_from_slice(&anchor_said.to_qb64b());
    let quadlets = u32::try_from(couple.len().div_euclid(4))?;
    let mut wire = event.as_bytes().to_vec();
    wire.extend_from_slice(&CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?);
    wire.extend_from_slice(&couple);
    Ok(wire)
}

fn build_qvi_acdc(
    issuer: &Identifier<'static>,
    registry: &Said<'static>,
    qvi_issuee: &Identifier<'static>,
    lei: &str,
    edges: Option<&[EdgeRule<'_>]>,
) -> Result<SerializedAcdc, TestError> {
    let extra = format!(r#"{{"dt":"{T_2026_10_01}","LEI":"{lei}"}}"#);
    let mut builder =
        AcdcBuilder::with_schema_said(issuer.clone(), parse_said(GLEIF_QVI_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(qvi_issuee.clone(), Some(&extra))?
            .rules_json(VLEI_RULES_JSON)?;
    if let Some(rules) = edges {
        builder = builder.edges(None, rules)?;
    }
    Ok(builder.build()?)
}

fn build_capability_grant_acdc(
    issuer: &Identifier<'static>,
    registry: &Said<'static>,
    holder: &Identifier<'static>,
    caveats: &CaveatSet,
    edges: Option<&[EdgeRule<'_>]>,
) -> Result<SerializedAcdc, TestError> {
    let encoded_caveats = caveats.encode_json_value()?;
    let extra = format!(r#"{{"dt":"{T_2026_10_01}","caveats":{encoded_caveats}}}"#);
    let mut builder = AcdcBuilder::with_schema_said(
        issuer.clone(),
        parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?,
    )
    .registry(registry.clone())
    .targeted_attributes(holder.clone(), Some(&extra))?;
    if let Some(rules) = edges {
        builder = builder.edges(None, rules)?;
    }
    Ok(builder.build()?)
}

fn build_signed_derivative_exn(
    sender: &ControlledLedger,
    route: &str,
    cited_dossier_said: &Said<'_>,
) -> Result<Vec<u8>, TestError> {
    let attrs = format!(r#"{{"dossier_said":"{}"}}"#, cited_dossier_said.to_qb64());
    let draft = ExnDraft {
        sender: sender.aid.clone(),
        receiver: None,
        prior: None,
        datetime: T_2026_10_05,
        route,
        modifiers: "{}",
        attributes: &attrs,
        revision: ExnRevision::Keri10 {
            embeds: ExnEmbeds::Empty,
        },
    };
    let exn = Exn::from_draft(&draft, JsonLimits::new(1024, 32))?;
    let serialized = exn.serialize()?;
    let sig = sender
        .current
        .pair
        .sign_indexed(serialized.as_bytes(), 0, IndexMode::Both)?;
    let group = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    Ok(serialized.frame_v1(&group)?)
}

fn flip_last_signature_byte(frame: &mut [u8]) {
    if let Some(last) = frame.last_mut() {
        *last = if *last == b'A' { b'B' } else { b'A' };
    }
}

fn jwk_verification_method(
    controller: &str,
    vm_id: &str,
    verifying_key: &VerifyingKey<'_>,
) -> Result<Value, TestError> {
    let jwk_json = PublicJwk::from_verfer(verifying_key.as_matter())?.to_canonical_json();
    let mut jwk_obj: Map<String, Value> = serde_json::from_str(&jwk_json)?;
    jwk_obj.insert(String::from("kid"), Value::String(verifying_key.to_qb64()));
    Ok(json!({
        "id": vm_id,
        "type": "JsonWebKey",
        "controller": controller,
        "publicKeyJwk": Value::Object(jwk_obj),
    }))
}

fn build_single_key_did_json(
    did_uri: &DidWebsUri,
    verifying_key: &VerifyingKey<'_>,
) -> Result<Vec<u8>, TestError> {
    let did_str = did_uri.as_str();
    let vm_id = format!("#{}", verifying_key.to_qb64());
    let vm = jwk_verification_method(did_str, &vm_id, verifying_key)?;
    Ok(serde_json::to_vec(&json!({
        "id": did_str,
        "verificationMethod": [vm],
        "alsoKnownAs": [did_str],
    }))?)
}

// ===========================================================================
// 1. `VerificationPolicy::gleif_vlei()` & `TrustedRootSet` (`B3`)
// ===========================================================================

#[test]
fn gleif_vlei_policy_and_production_trusted_roots_match_spec() -> TestOutcome {
    assert_eq!(MAX_EDGES_PER_ACDC, 8);
    assert_eq!(MAX_CAVEAT_AUDIENCES, 16);
    assert_eq!(MAX_CAVEAT_PREFIXES, 16);
    assert_eq!(MAX_CAVEAT_CEILINGS, 16);

    let all_standard_saids = [
        GLEIF_QVI_SCHEMA_SAID,
        GLEIF_LEGAL_ENTITY_SCHEMA_SAID,
        GLEIF_OOR_AUTH_SCHEMA_SAID,
        GLEIF_OOR_SCHEMA_SAID,
        GLEIF_ECR_AUTH_SCHEMA_SAID,
        GLEIF_ECR_SCHEMA_SAID,
        GLEIF_IXBRL_ATTESTATION_SCHEMA_SAID,
        DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID,
        DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID,
        SELO_ORGANIZATION_SCHEMA_SAID,
        SELO_ORG_ROLE_SCHEMA_SAID,
        SELO_CAPABILITY_GRANT_SCHEMA_SAID,
        SELO_OAUTH_CLIENT_SCHEMA_SAID,
        SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID,
    ];
    let distinct: BTreeSet<&str> = all_standard_saids.into_iter().collect();
    assert_eq!(distinct.len(), 14);

    let policy = VerificationPolicy::gleif_vlei();
    assert_eq!(policy.min_witness_count(), 3);
    assert_eq!(policy.max_delegation_depth_limit(), 8);

    let empty_roots = TrustedRootSet::from_identifiers([]);
    assert!(empty_roots.is_empty());
    assert_eq!(empty_roots.as_slice(), []);

    let production = TrustedRootSet::gleif_production();
    assert!(!production.is_empty());
    let internal_aid = parse_identifier(GLEIF_INTERNAL_ROOT_AID)?;
    let external_aid = parse_identifier(GLEIF_EXTERNAL_ROOT_AID)?;
    assert!(production.as_slice().contains(&internal_aid));
    assert!(production.as_slice().contains(&external_aid));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn b3_pinned_delegated_root_without_delegator_kel_anchor_is_rejected() -> TestOutcome {
    let pool = ThreeWitnessPool::generate()?;
    let mut internal_root = ControlledLedger::incept_witnessed(&pool)?;
    let mut delegated_root =
        ControlledLedger::incept_delegated_witnessed(&mut internal_root, &pool)?;
    let qvi_holder = ControlledLedger::incept_witnessed(&pool)?;

    let reg = delegated_root.issue_v1_registry(0x11, Some(&pool))?;
    let qvi_acdc = build_qvi_acdc(
        &delegated_root.aid,
        &reg.registry_said,
        &qvi_holder.aid,
        SAMPLE_LEI_QVI,
        None,
    )?;
    let iss = delegated_root.anchor_v1_issuance(
        &reg.registry_said,
        qvi_acdc.said(),
        T_2026_10_01,
        Some(&pool),
    )?;

    // Pin `delegated_root.aid` (`dip`) directly in `TrustedRootSet`, then omit `internal_root`'s
    // anchoring KEL stream (`B3` attack: prefix pinning MUST NEVER bypass KERI KEL delegation!).
    let pinned_delegate_only = TrustedRootSet::from_identifiers([delegated_root.aid.clone()]);
    let delegated_kel_wire = delegated_root.stream_bytes();
    let internal_kel_wire = internal_root.stream_bytes();
    let qvi_holder_kel_wire = qvi_holder.stream_bytes();

    let unanchored_presentation = AuthorizationPresentation {
        leaf_acdc_json: qvi_acdc.as_bytes(),
        chain_acdc_jsons: &[],
        kel_streams: &[&delegated_kel_wire, &qvi_holder_kel_wire],
        tel_frames: &[&reg.vcp_frame, &iss.iss_frame],
        blindable_openings: &[],
        schemas: &[],
        trusted_roots: &pinned_delegate_only,
        custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
    };

    let verifier = Verifier::new(VerificationPolicy::gleif_vlei());
    let rejected = verifier.verify_authorization_chain(&unanchored_presentation, 1_790_000_000);
    assert!(
        matches!(
            &rejected,
            Err(AcdcVerifyError::MissingDelegatorAnchor { delegate })
                if *delegate == delegated_root.aid
        ),
        "expected MissingDelegatorAnchor for pinned dip root, got {rejected:?}"
    );

    // Defect-inversion proof: supplying `internal_root`'s anchoring KEL succeeds cleanly.
    let anchored_presentation = AuthorizationPresentation {
        kel_streams: &[
            &internal_kel_wire,
            &delegated_kel_wire,
            &qvi_holder_kel_wire,
        ],
        ..unanchored_presentation
    };
    let chain_verdict =
        verifier.verify_authorization_chain(&anchored_presentation, 1_790_000_000)?;
    assert_eq!(chain_verdict.leaf_holder, qvi_holder.aid);
    assert_eq!(chain_verdict.leaf_credential_said, *qvi_acdc.said());
    assert_eq!(
        chain_verdict.root_issuers.as_slice(),
        std::slice::from_ref(&delegated_root.aid)
    );
    Ok(())
}

// ===========================================================================
// 2. `CaveatSet` Bounded Meet Semilattice, Wire Codec, `evaluate`, & Attenuation
// ===========================================================================

#[test]
fn resource_prefix_parse_and_evaluate_reject_all_traversal_vectors() -> TestOutcome {
    let forbidden_paths = [
        "",
        "/orgs/../admin",
        "/orgs/./a",
        "/orgs\\a",
        "/orgs/%2e%2e/x",
        "/orgs/%2E/x",
        "/orgs/%2f/x",
        "/orgs/%2F/x",
        "/orgs/%5c/x",
        "/orgs/%5C/x",
        "/orgs/%00/x",
        "/orgs/\0",
        "..",
        ".",
    ];

    let aud = synthetic_identifier(0x01)?;
    let unrestricted = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        CeilingSet::try_from_ceilings([])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0x0f),
            not_before_unix_s: 100,
            expires_at_unix_s: 200,
            remaining_delegation_depth: 2,
        },
    );

    for bad in forbidden_paths {
        assert_eq!(
            ResourcePrefix::parse(bad),
            Err(CaveatDecodeError::InvalidResourcePrefix),
            "ResourcePrefix::parse accepted forbidden vector {bad:?}"
        );
        let query = AuthorizationQuery {
            target_audience: &aud,
            target_resource_path: bad,
            required_ops: OpBitmask::new(1),
            requested_spends: &[],
            eval_unix_s: 150,
        };
        assert_eq!(
            unrestricted.evaluate(&query),
            Err(CaveatDenial::MalformedTargetResource),
            "CaveatSet::evaluate accepted forbidden target path {bad:?}"
        );
    }

    let acme = ResourcePrefix::parse("/orgs/acme")?;
    assert_eq!(acme.as_str(), "/orgs/acme");
    assert_eq!(acme.compare_prefix("/orgs/acme"), PrefixRelation::Dominates);
    assert_eq!(
        acme.compare_prefix("/orgs/acme/repos"),
        PrefixRelation::Dominates
    );
    assert_eq!(
        acme.compare_prefix("/orgs/acme/"),
        PrefixRelation::Dominates
    );
    assert_eq!(acme.compare_prefix("/orgs/acmex"), PrefixRelation::Disjoint);
    assert_eq!(acme.compare_prefix("/orgs/acm"), PrefixRelation::Disjoint);

    let trailing = ResourcePrefix::parse("/orgs/acme/")?;
    assert_eq!(
        trailing.compare_prefix("/orgs/acme/repos"),
        PrefixRelation::Dominates
    );
    assert_eq!(
        trailing.compare_prefix("/orgs/acme"),
        PrefixRelation::Disjoint
    );
    Ok(())
}

#[test]
fn agy_l1_resource_prefix_single_slash_guard() -> TestOutcome {
    let aud = synthetic_identifier(0x04)?;
    let unrestricted = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        CeilingSet::try_from_ceilings([])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0x0f),
            not_before_unix_s: 100,
            expires_at_unix_s: 200,
            remaining_delegation_depth: 2,
        },
    );

    let root_prefix = ResourcePrefix::parse("/")?;
    assert_eq!(root_prefix.as_str(), "/");
    assert_eq!(root_prefix.compare_prefix("/"), PrefixRelation::Dominates);
    assert_eq!(
        root_prefix.compare_prefix("/orgs/acme"),
        PrefixRelation::Dominates
    );

    let orgs_slash = ResourcePrefix::parse("/orgs/")?;
    assert_eq!(orgs_slash.as_str(), "/orgs/");
    assert_eq!(
        orgs_slash.compare_prefix("/orgs/"),
        PrefixRelation::Dominates
    );

    for admitted_target in ["/", "/orgs/"] {
        let query = AuthorizationQuery {
            target_audience: &aud,
            target_resource_path: admitted_target,
            required_ops: OpBitmask::new(1),
            requested_spends: &[],
            eval_unix_s: 150,
        };
        assert_eq!(unrestricted.evaluate(&query), Ok(()));
    }
    Ok(())
}

#[test]
fn agy_l1_resource_prefix_and_evaluate_reject_double_slash_paths() -> TestOutcome {
    let aud = synthetic_identifier(0x05)?;
    let unrestricted = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        CeilingSet::try_from_ceilings([])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0x0f),
            not_before_unix_s: 100,
            expires_at_unix_s: 200,
            remaining_delegation_depth: 2,
        },
    );

    for double_slash in ["//evil.example/admin", "/orgs//acme"] {
        assert_eq!(
            ResourcePrefix::parse(double_slash),
            Err(CaveatDecodeError::InvalidResourcePrefix),
            "ResourcePrefix::parse accepted double-slash vector {double_slash:?}"
        );
        let query = AuthorizationQuery {
            target_audience: &aud,
            target_resource_path: double_slash,
            required_ops: OpBitmask::new(1),
            requested_spends: &[],
            eval_unix_s: 150,
        };
        assert_eq!(
            unrestricted.evaluate(&query),
            Err(CaveatDenial::MalformedTargetResource),
            "CaveatSet::evaluate accepted double-slash target {double_slash:?}"
        );
    }
    Ok(())
}

#[test]
fn caveat_normal_forms_audience_prefix_and_ceiling_key_union_merge() -> TestOutcome {
    let id_a = synthetic_identifier(0x01)?;
    let id_b = synthetic_identifier(0x02)?;
    let id_c = synthetic_identifier(0x03)?;

    let permuted =
        AudienceSet::from_identifiers([id_c.clone(), id_a.clone(), id_b.clone(), id_a.clone()]);
    let canonical = AudienceSet::from_identifiers([id_a.clone(), id_b, id_c]);
    assert_eq!(permuted, canonical);
    assert_eq!(permuted.as_slice().len(), 3);
    assert!(!permuted.is_empty());

    let pruned = PrefixSet::from_prefixes([
        ResourcePrefix::parse("/orgs/acme/repos")?,
        ResourcePrefix::parse("/orgs/acme")?,
        ResourcePrefix::parse("/orgs/beta/ci")?,
        ResourcePrefix::parse("/orgs/acme/repos/1")?,
    ]);
    let expected_prefixes = PrefixSet::from_prefixes([
        ResourcePrefix::parse("/orgs/acme")?,
        ResourcePrefix::parse("/orgs/beta/ci")?,
    ]);
    assert_eq!(pruned, expected_prefixes);
    assert_eq!(pruned.as_slice().len(), 2);

    assert_eq!(
        NumericCeiling::from_name("", 10),
        Err(CaveatDecodeError::InvalidDimensionKey)
    );
    assert_eq!(
        NumericCeiling::from_name("0123456789abcdefX", 10),
        Err(CaveatDecodeError::InvalidDimensionKey)
    );
    let usd_100 = NumericCeiling::from_name("usd", 100)?;
    assert_eq!(usd_100.dimension_name(), Some("usd"));
    let usd_80 = NumericCeiling::from_name("usd", 80)?;
    let eur_50 = NumericCeiling::from_name("eur", 50)?;
    assert_eq!(
        CeilingSet::try_from_ceilings([usd_100, usd_80]),
        Err(CaveatDecodeError::DuplicateCeilingDimension)
    );

    let core = CaveatCore {
        allowed_ops: OpBitmask::new(0b0111),
        not_before_unix_s: 1_000,
        expires_at_unix_s: 2_000,
        remaining_delegation_depth: 3,
    };
    let left = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        CeilingSet::try_from_ceilings([usd_100])?,
        core,
    );
    let right = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        CeilingSet::try_from_ceilings([eur_50, usd_80])?,
        core,
    );

    // Key-union `min` merge: `[("usd", 100)] ⊓ [("eur", 50), ("usd", 80)] == [("eur", 50), ("usd", 80)]`
    let merged = left.meet(&right);
    assert_eq!(
        merged.ceilings(),
        &CeilingSet::try_from_ceilings([eur_50, usd_80])?
    );

    let within_both = [
        CeilingSpend {
            dimension_key: eur_50.dimension_key,
            requested_amount: 50,
        },
        CeilingSpend {
            dimension_key: usd_80.dimension_key,
            requested_amount: 80,
        },
    ];
    let ok_query = AuthorizationQuery {
        target_audience: &id_a,
        target_resource_path: "/orgs/acme",
        required_ops: OpBitmask::new(1),
        requested_spends: &within_both,
        eval_unix_s: 1_500,
    };
    assert_eq!(merged.evaluate(&ok_query), Ok(()));

    let eur_exceeded = [CeilingSpend {
        dimension_key: eur_50.dimension_key,
        requested_amount: 51,
    }];
    assert_eq!(
        merged.evaluate(&AuthorizationQuery {
            requested_spends: &eur_exceeded,
            ..ok_query
        }),
        Err(CaveatDenial::CeilingExceeded)
    );
    Ok(())
}

fn arb_audience_scope() -> impl Strategy<Value = AudienceScope> {
    let pool: Vec<Identifier<'static>> = (1_u8..=5)
        .filter_map(|seed| synthetic_identifier(seed).ok())
        .collect();
    (0_u8..=3, prop_vec(0_usize..5, 0..=5)).prop_map(move |(tag, indices)| {
        if tag == 0 {
            AudienceScope::Any
        } else {
            let chosen = indices.into_iter().filter_map(|i| pool.get(i).cloned());
            AudienceScope::Restricted {
                allowed: AudienceSet::from_identifiers(chosen),
            }
        }
    })
}

fn arb_resource_scope() -> impl Strategy<Value = ResourceScope> {
    const CANDIDATES: [&str; 7] = [
        "/",
        "/orgs",
        "/orgs/",
        "/orgs/acme",
        "/orgs/acme/",
        "/orgs/acme/repos",
        "/orgs/acmex",
    ];
    (0_u8..=3, prop_vec(0_usize..CANDIDATES.len(), 0..=4)).prop_map(|(tag, indices)| {
        if tag == 0 {
            ResourceScope::Unrestricted
        } else {
            let parsed = indices.into_iter().filter_map(|i| {
                CANDIDATES
                    .get(i)
                    .and_then(|s| ResourcePrefix::parse(s).ok())
            });
            ResourceScope::Prefixes {
                allowed: PrefixSet::from_prefixes(parsed),
            }
        }
    })
}

fn arb_ceiling_set() -> impl Strategy<Value = CeilingSet> {
    const DIMS: [&str; 4] = ["api", "eur", "tokens", "usd"];
    prop_vec(any::<Option<u16>>(), DIMS.len()).prop_filter_map("distinct valid ceilings", |vals| {
        let ceilings = DIMS.iter().zip(vals).filter_map(|(name, maybe_v)| {
            maybe_v.and_then(|v| NumericCeiling::from_name(name, u64::from(v)).ok())
        });
        CeilingSet::try_from_ceilings(ceilings).ok()
    })
}

fn arb_caveat_set() -> impl Strategy<Value = CaveatSet> {
    (
        arb_audience_scope(),
        arb_resource_scope(),
        arb_ceiling_set(),
        0_u64..=0x0f,
        0_u64..=20,
        0_u64..=20,
        0_u8..=8,
    )
        .prop_map(
            |(audiences, resources, ceilings, bits, not_before, expires_at, depth)| {
                CaveatSet::new(
                    audiences,
                    resources,
                    ceilings,
                    CaveatCore {
                        allowed_ops: OpBitmask::new(bits),
                        not_before_unix_s: not_before,
                        expires_at_unix_s: expires_at,
                        remaining_delegation_depth: depth,
                    },
                )
            },
        )
}

#[derive(Clone, Debug)]
struct SpendDraft {
    dim_index: usize,
    amount: u16,
}

#[derive(Clone, Debug)]
struct GeneratedAuthQuery {
    audience: Identifier<'static>,
    target_path: &'static str,
    required_ops: u64,
    spends: Vec<SpendDraft>,
    eval_unix_s: u64,
}

fn arb_auth_query() -> impl Strategy<Value = GeneratedAuthQuery> {
    const QUERY_PATHS: [&str; 9] = [
        "/",
        "/orgs",
        "/orgs/acme",
        "/orgs/acme/",
        "/orgs/acme/repos",
        "/orgs/acme/repos/1",
        "/orgs/acmex",
        "/orgs/../admin",
        "",
    ];
    let aud_pool: Vec<Identifier<'static>> = (1_u8..=6)
        .filter_map(|seed| synthetic_identifier(seed).ok())
        .collect();
    let spend_strategy =
        (0_usize..4, any::<u16>()).prop_map(|(dim_index, amount)| SpendDraft { dim_index, amount });
    (
        0_usize..6,
        0_usize..QUERY_PATHS.len(),
        0_u64..=0x0f,
        prop_vec(spend_strategy, 0..=3),
        0_u64..=22,
    )
        .prop_filter_map(
            "valid generated query",
            move |(aud_i, path_i, required_ops, spends, eval_unix_s)| {
                let audience = aud_pool.get(aud_i)?.clone();
                let target_path = *QUERY_PATHS.get(path_i)?;
                Some(GeneratedAuthQuery {
                    audience,
                    target_path,
                    required_ops,
                    spends,
                    eval_unix_s,
                })
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    #[cfg_attr(miri, ignore)]
    fn proptest_caveat_set_semilattice_laws_and_evaluate_soundness(
        a in arb_caveat_set(),
        b in arb_caveat_set(),
        c in arb_caveat_set(),
        q in arb_auth_query(),
    ) {
        const DIMS: [&str; 4] = ["api", "eur", "tokens", "usd"];

        // 1. Idempotence: `a ⊓ a == a`
        prop_assert_eq!(a.meet(&a), a.clone());

        // 2. Commutativity: `a ⊓ b == b ⊓ a`
        let ab = a.meet(&b);
        let ba = b.meet(&a);
        prop_assert_eq!(&ab, &ba);

        // 3. Associativity: `(a ⊓ b) ⊓ c == a ⊓ (b ⊓ c)`
        prop_assert_eq!(ab.meet(&c), a.meet(&b.meet(&c)));

        // 4. Soundness & completeness wrt `evaluate`
        let spends: Vec<CeilingSpend> = q
            .spends
            .iter()
            .filter_map(|draft| {
                let dim_name = *DIMS.get(draft.dim_index)?;
                let ceiling = NumericCeiling::from_name(dim_name, 0).ok()?;
                Some(CeilingSpend {
                    dimension_key: ceiling.dimension_key,
                    requested_amount: u64::from(draft.amount),
                })
            })
            .collect();
        let query = AuthorizationQuery {
            target_audience: &q.audience,
            target_resource_path: q.target_path,
            required_ops: OpBitmask::new(q.required_ops),
            requested_spends: &spends,
            eval_unix_s: q.eval_unix_s,
        };
        prop_assert_eq!(
            ab.evaluate(&query).is_ok(),
            a.evaluate(&query).is_ok() && b.evaluate(&query).is_ok()
        );
    }
}

fn build_widened_caveat_candidates(
    attenuated_child: &CaveatSet,
    admitted_aud: Identifier<'static>,
    stranger_aud: Identifier<'static>,
) -> Result<Vec<CaveatSet>, TestError> {
    let usd_101 = NumericCeiling::from_name("usd", 101)?;
    Ok(vec![
        CaveatSet::new(
            AudienceScope::Any,
            attenuated_child.resources().clone(),
            attenuated_child.ceilings().clone(),
            attenuated_child.core(),
        ),
        CaveatSet::new(
            AudienceScope::Restricted {
                allowed: AudienceSet::from_identifiers([admitted_aud, stranger_aud]),
            },
            attenuated_child.resources().clone(),
            attenuated_child.ceilings().clone(),
            attenuated_child.core(),
        ),
        CaveatSet::new(
            attenuated_child.audiences().clone(),
            ResourceScope::Unrestricted,
            attenuated_child.ceilings().clone(),
            attenuated_child.core(),
        ),
        CaveatSet::new(
            attenuated_child.audiences().clone(),
            ResourceScope::Prefixes {
                allowed: PrefixSet::from_prefixes([ResourcePrefix::parse("/orgs/acmex")?]),
            },
            attenuated_child.ceilings().clone(),
            attenuated_child.core(),
        ),
        CaveatSet::new(
            attenuated_child.audiences().clone(),
            attenuated_child.resources().clone(),
            CeilingSet::try_from_ceilings([usd_101])?,
            attenuated_child.core(),
        ),
        CaveatSet::new(
            attenuated_child.audiences().clone(),
            attenuated_child.resources().clone(),
            CeilingSet::try_from_ceilings([])?,
            attenuated_child.core(),
        ),
        CaveatSet::new(
            attenuated_child.audiences().clone(),
            attenuated_child.resources().clone(),
            attenuated_child.ceilings().clone(),
            CaveatCore {
                allowed_ops: OpBitmask::new(0b1111),
                ..attenuated_child.core()
            },
        ),
        CaveatSet::new(
            attenuated_child.audiences().clone(),
            attenuated_child.resources().clone(),
            attenuated_child.ceilings().clone(),
            CaveatCore {
                not_before_unix_s: 999,
                ..attenuated_child.core()
            },
        ),
        CaveatSet::new(
            attenuated_child.audiences().clone(),
            attenuated_child.resources().clone(),
            attenuated_child.ceilings().clone(),
            CaveatCore {
                expires_at_unix_s: 2_001,
                ..attenuated_child.core()
            },
        ),
    ])
}

#[test]
fn verify_edge_attenuation_enforces_strict_depth_and_monotonic_narrowing() -> TestOutcome {
    let aud_1 = synthetic_identifier(0x11)?;
    let aud_2 = synthetic_identifier(0x12)?;
    let aud_3 = synthetic_identifier(0x13)?;
    let usd_100 = NumericCeiling::from_name("usd", 100)?;
    let usd_80 = NumericCeiling::from_name("usd", 80)?;
    let eur_40 = NumericCeiling::from_name("eur", 40)?;

    let parent = CaveatSet::new(
        AudienceScope::Restricted {
            allowed: AudienceSet::from_identifiers([aud_1.clone(), aud_2]),
        },
        ResourceScope::Prefixes {
            allowed: PrefixSet::from_prefixes([ResourcePrefix::parse("/orgs/acme")?]),
        },
        CeilingSet::try_from_ceilings([usd_100])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0b0111),
            not_before_unix_s: 1_000,
            expires_at_unix_s: 2_000,
            remaining_delegation_depth: 2,
        },
    );

    let attenuated_child = CaveatSet::new(
        AudienceScope::Restricted {
            allowed: AudienceSet::from_identifiers([aud_1.clone()]),
        },
        ResourceScope::Prefixes {
            allowed: PrefixSet::from_prefixes([ResourcePrefix::parse("/orgs/acme/repos")?]),
        },
        CeilingSet::try_from_ceilings([eur_40, usd_80])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0b0011),
            not_before_unix_s: 1_100,
            expires_at_unix_s: 1_900,
            remaining_delegation_depth: 1,
        },
    );
    assert_eq!(
        verify_edge_attenuation(&parent, &attenuated_child),
        Ok(attenuated_child.clone())
    );
    assert_eq!(
        parent.core().verify_attenuation(attenuated_child.core()),
        Ok(attenuated_child.core())
    );

    let zero_depth_parent = CaveatSet::new(
        parent.audiences().clone(),
        parent.resources().clone(),
        parent.ceilings().clone(),
        CaveatCore {
            remaining_delegation_depth: 0,
            ..parent.core()
        },
    );
    let zero_depth_child = CaveatSet::new(
        attenuated_child.audiences().clone(),
        attenuated_child.resources().clone(),
        attenuated_child.ceilings().clone(),
        CaveatCore {
            remaining_delegation_depth: 0,
            ..attenuated_child.core()
        },
    );
    assert_eq!(
        verify_edge_attenuation(&zero_depth_parent, &zero_depth_child),
        Err(AttenuationViolation::DepthExhausted)
    );

    for bad_depth in [2_u8, 3_u8] {
        let same_or_higher = CaveatSet::new(
            attenuated_child.audiences().clone(),
            attenuated_child.resources().clone(),
            attenuated_child.ceilings().clone(),
            CaveatCore {
                remaining_delegation_depth: bad_depth,
                ..attenuated_child.core()
            },
        );
        assert_eq!(
            verify_edge_attenuation(&parent, &same_or_higher),
            Err(AttenuationViolation::DepthNotDecreased)
        );
    }

    let widened_cases = build_widened_caveat_candidates(&attenuated_child, aud_1, aud_3)?;
    for (idx, candidate) in widened_cases.iter().enumerate() {
        assert_eq!(
            verify_edge_attenuation(&parent, candidate),
            Err(AttenuationViolation::AuthorityWidened),
            "widened case #{idx} was not rejected"
        );
    }
    Ok(())
}

struct InvalidCaveatWireCase {
    raw_json: String,
    expected_error: CaveatDecodeError,
}

fn build_invalid_caveat_wire_cases() -> Result<Vec<InvalidCaveatWireCase>, TestError> {
    let seventeen_audiences = (1_u8..=17)
        .map(|seed| synthetic_identifier(seed).map(|id| format!(r#""{}""#, identifier_qb64(&id))))
        .collect::<Result<Vec<_>, _>>()?
        .join(",");
    let seventeen_prefixes = (0..17)
        .map(|i| format!(r#""/orgs/p{i}""#))
        .collect::<Vec<_>>()
        .join(",");
    let seventeen_ceilings = (0..17)
        .map(|i| format!(r#"{{"dimension":"d{i}","max_value":10}}"#))
        .collect::<Vec<_>>()
        .join(",");

    Ok(vec![
        InvalidCaveatWireCase {
            raw_json: r#"{"caveats":{"allowed_ops":1,"not_before_unix_s":10,"expires_at_unix_s":20,"remaining_delegation_depth":1,"rogue":true}}"#.to_owned(),
            expected_error: CaveatDecodeError::UnknownField,
        },
        InvalidCaveatWireCase {
            raw_json: r#"{"caveats":{"allowed_ops":0,"not_before_unix_s":10,"expires_at_unix_s":20,"remaining_delegation_depth":1}}"#.to_owned(),
            expected_error: CaveatDecodeError::EmptyOrInvertedOnMint,
        },
        InvalidCaveatWireCase {
            raw_json: r#"{"caveats":{"allowed_ops":1,"not_before_unix_s":20,"expires_at_unix_s":20,"remaining_delegation_depth":1}}"#.to_owned(),
            expected_error: CaveatDecodeError::EmptyOrInvertedOnMint,
        },
        InvalidCaveatWireCase {
            raw_json: r#"{"caveats":{"allowed_ops":1,"not_before_unix_s":25,"expires_at_unix_s":20,"remaining_delegation_depth":1}}"#.to_owned(),
            expected_error: CaveatDecodeError::EmptyOrInvertedOnMint,
        },
        InvalidCaveatWireCase {
            raw_json: r#"{"caveats":{"audiences":[],"allowed_ops":1,"not_before_unix_s":10,"expires_at_unix_s":20,"remaining_delegation_depth":1}}"#.to_owned(),
            expected_error: CaveatDecodeError::EmptyOrInvertedOnMint,
        },
        InvalidCaveatWireCase {
            raw_json: r#"{"caveats":{"resources":[],"allowed_ops":1,"not_before_unix_s":10,"expires_at_unix_s":20,"remaining_delegation_depth":1}}"#.to_owned(),
            expected_error: CaveatDecodeError::EmptyOrInvertedOnMint,
        },
        InvalidCaveatWireCase {
            raw_json: format!(
                r#"{{"caveats":{{"audiences":[{seventeen_audiences}],"allowed_ops":1,"not_before_unix_s":10,"expires_at_unix_s":20,"remaining_delegation_depth":1}}}}"#
            ),
            expected_error: CaveatDecodeError::BudgetExceeded,
        },
        InvalidCaveatWireCase {
            raw_json: format!(
                r#"{{"caveats":{{"resources":[{seventeen_prefixes}],"allowed_ops":1,"not_before_unix_s":10,"expires_at_unix_s":20,"remaining_delegation_depth":1}}}}"#
            ),
            expected_error: CaveatDecodeError::BudgetExceeded,
        },
        InvalidCaveatWireCase {
            raw_json: format!(
                r#"{{"caveats":{{"ceilings":[{seventeen_ceilings}],"allowed_ops":1,"not_before_unix_s":10,"expires_at_unix_s":20,"remaining_delegation_depth":1}}}}"#
            ),
            expected_error: CaveatDecodeError::BudgetExceeded,
        },
        InvalidCaveatWireCase {
            raw_json: r#"{"caveats":{"ceilings":[{"dimension":"usd","max_value":10},{"dimension":"usd","max_value":20}],"allowed_ops":1,"not_before_unix_s":10,"expires_at_unix_s":20,"remaining_delegation_depth":1}}"#.to_owned(),
            expected_error: CaveatDecodeError::DuplicateCeilingDimension,
        },
        InvalidCaveatWireCase {
            raw_json: r#"{"caveats":"not-an-object"}"#.to_owned(),
            expected_error: CaveatDecodeError::MalformedField,
        },
    ])
}

#[test]
fn caveat_wire_codec_round_trip_absent_ok_none_and_fail_closed_rejections() -> TestOutcome {
    let limits = JsonLimits::new(1024, 32);

    let absent_view =
        JsonObjectView::parse(br#"{"dt":"2026-10-01T00:00:00.000000+00:00"}"#, limits)?;
    assert_eq!(CaveatSet::from_attributes_view(&absent_view), Ok(None));

    let aud_a = synthetic_identifier(0x21)?;
    let aud_b = synthetic_identifier(0x22)?;
    let valid_restricted = CaveatSet::new(
        AudienceScope::Restricted {
            allowed: AudienceSet::from_identifiers([aud_b, aud_a]),
        },
        ResourceScope::Prefixes {
            allowed: PrefixSet::from_prefixes([
                ResourcePrefix::parse("/orgs/acme")?,
                ResourcePrefix::parse("/orgs/beta")?,
            ]),
        },
        CeilingSet::try_from_ceilings([
            NumericCeiling::from_name("usd", 250)?,
            NumericCeiling::from_name("rpm", 60)?,
        ])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0b0101),
            not_before_unix_s: 1_700_000_000,
            expires_at_unix_s: 1_700_003_600,
            remaining_delegation_depth: 4,
        },
    );
    valid_restricted.validate_for_mint()?;
    assert_eq!(valid_restricted.allowed_ops(), OpBitmask::new(0b0101));
    assert_eq!(valid_restricted.not_before_unix_s(), 1_700_000_000);
    assert_eq!(valid_restricted.expires_at_unix_s(), 1_700_003_600);
    assert_eq!(valid_restricted.remaining_delegation_depth(), 4);

    let encoded = valid_restricted.encode_json_value()?;
    let wrapped = format!(r#"{{"dt":"{T_2026_10_01}","caveats":{encoded}}}"#);
    let parsed_view = JsonObjectView::parse(wrapped.as_bytes(), limits)?;
    assert_eq!(
        CaveatSet::from_attributes_view(&parsed_view),
        Ok(Some(valid_restricted))
    );

    let valid_unrestricted = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        CeilingSet::try_from_ceilings([])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(1),
            not_before_unix_s: 0,
            expires_at_unix_s: 10,
            remaining_delegation_depth: 0,
        },
    );
    let encoded_unres = valid_unrestricted.encode_json_value()?;
    let wrapped_unres = format!(r#"{{"dt":"{T_2026_10_01}","caveats":{encoded_unres}}}"#);
    let unres_view = JsonObjectView::parse(wrapped_unres.as_bytes(), limits)?;
    assert_eq!(
        CaveatSet::from_attributes_view(&unres_view),
        Ok(Some(valid_unrestricted))
    );

    for case in build_invalid_caveat_wire_cases()? {
        let view = JsonObjectView::parse(case.raw_json.as_bytes(), limits)?;
        assert_eq!(
            CaveatSet::from_attributes_view(&view),
            Err(case.expected_error),
            "payload {} did not fail with {:?}",
            case.raw_json,
            case.expected_error
        );
    }
    Ok(())
}

// ===========================================================================
// 3. `Verifier::verify_authorization_chain`
// ===========================================================================

struct VleiChainContext {
    pool: ThreeWitnessPool,
    internal_root: ControlledLedger,
    external_root: ControlledLedger,
    qvi: ControlledLedger,
    legal_entity: ControlledLedger,
    officer: ControlledLedger,
    qvi_acdc: SerializedAcdc,
    le_acdc: SerializedAcdc,
    oor_auth_acdc: SerializedAcdc,
    oor_acdc: SerializedAcdc,
    tel_frames: Vec<Vec<u8>>,
}

fn build_four_hop_vlei_chain() -> Result<VleiChainContext, TestError> {
    let pool = ThreeWitnessPool::generate()?;
    let mut internal_root = ControlledLedger::incept_witnessed(&pool)?;
    let mut external_root =
        ControlledLedger::incept_delegated_witnessed(&mut internal_root, &pool)?;
    let mut qvi = ControlledLedger::incept_witnessed(&pool)?;
    let mut legal_entity = ControlledLedger::incept_witnessed(&pool)?;
    let officer = ControlledLedger::incept_witnessed(&pool)?;

    let mut tel_frames = Vec::new();

    // 1. External Root -> QVI
    let ext_reg = external_root.issue_v1_registry(0x21, Some(&pool))?;
    tel_frames.push(ext_reg.vcp_frame);
    let qvi_acdc = build_qvi_acdc(
        &external_root.aid,
        &ext_reg.registry_said,
        &qvi.aid,
        SAMPLE_LEI_QVI,
        None,
    )?;
    let qvi_iss = external_root.anchor_v1_issuance(
        &ext_reg.registry_said,
        qvi_acdc.said(),
        T_2026_10_01,
        Some(&pool),
    )?;
    tel_frames.push(qvi_iss.iss_frame);

    // 2. QVI -> LegalEntity (`e.qvi` with omitted `"o"`, `B2`!)
    let qvi_reg = qvi.issue_v1_registry(0x22, Some(&pool))?;
    tel_frames.push(qvi_reg.vcp_frame);
    let le_extra = format!(r#"{{"dt":"{T_2026_10_01}","LEI":"{SAMPLE_LEI_ENTITY}"}}"#);
    let qvi_edge = EdgeRule::new("qvi", qvi_acdc.said().clone())
        .with_schema(parse_said(GLEIF_QVI_SCHEMA_SAID)?);
    let le_acdc =
        AcdcBuilder::with_schema_said(qvi.aid.clone(), parse_said(GLEIF_LEGAL_ENTITY_SCHEMA_SAID)?)
            .registry(qvi_reg.registry_said.clone())
            .targeted_attributes(legal_entity.aid.clone(), Some(&le_extra))?
            .edges(None, std::slice::from_ref(&qvi_edge))?
            .rules_json(VLEI_RULES_JSON)?
            .build()?;
    let le_iss = qvi.anchor_v1_issuance(
        &qvi_reg.registry_said,
        le_acdc.said(),
        T_2026_10_01,
        Some(&pool),
    )?;
    tel_frames.push(le_iss.iss_frame);

    // 3. LegalEntity -> OorAuthorization (`e.le` with omitted `"o"`, `B2`!)
    let le_reg = legal_entity.issue_v1_registry(0x23, Some(&pool))?;
    tel_frames.push(le_reg.vcp_frame);
    let officer_aid_str = identifier_qb64(&officer.aid);
    let oor_auth_extra = format!(
        r#"{{"dt":"{T_2026_10_01}","AID":"{officer_aid_str}","LEI":"{SAMPLE_LEI_ENTITY}","personLegalName":"Ada Lovelace","officialRole":"Chief Cryptographer"}}"#
    );
    let le_edge = EdgeRule::new("le", le_acdc.said().clone())
        .with_schema(parse_said(GLEIF_LEGAL_ENTITY_SCHEMA_SAID)?);
    let oor_auth_acdc = AcdcBuilder::with_schema_said(
        legal_entity.aid.clone(),
        parse_said(GLEIF_OOR_AUTH_SCHEMA_SAID)?,
    )
    .registry(le_reg.registry_said.clone())
    .targeted_attributes(qvi.aid.clone(), Some(&oor_auth_extra))?
    .edges(None, std::slice::from_ref(&le_edge))?
    .rules_json(VLEI_RULES_JSON)?
    .build()?;
    let oor_auth_iss = legal_entity.anchor_v1_issuance(
        &le_reg.registry_said,
        oor_auth_acdc.said(),
        T_2026_10_01,
        Some(&pool),
    )?;
    tel_frames.push(oor_auth_iss.iss_frame);

    // 4. QVI -> OOR (`e.auth` with omitted `"o"`, `B2`!)
    let oor_extra = format!(
        r#"{{"dt":"{T_2026_10_01}","LEI":"{SAMPLE_LEI_ENTITY}","personLegalName":"Ada Lovelace","officialRole":"Chief Cryptographer"}}"#
    );
    let auth_edge = EdgeRule::new("auth", oor_auth_acdc.said().clone())
        .with_schema(parse_said(GLEIF_OOR_AUTH_SCHEMA_SAID)?);
    let oor_acdc =
        AcdcBuilder::with_schema_said(qvi.aid.clone(), parse_said(GLEIF_OOR_SCHEMA_SAID)?)
            .registry(qvi_reg.registry_said.clone())
            .targeted_attributes(officer.aid.clone(), Some(&oor_extra))?
            .edges(None, std::slice::from_ref(&auth_edge))?
            .rules_json(VLEI_RULES_JSON)?
            .build()?;
    let oor_iss = qvi.anchor_v1_issuance(
        &qvi_reg.registry_said,
        oor_acdc.said(),
        T_2026_10_01,
        Some(&pool),
    )?;
    tel_frames.push(oor_iss.iss_frame);

    Ok(VleiChainContext {
        pool,
        internal_root,
        external_root,
        qvi,
        legal_entity,
        officer,
        qvi_acdc,
        le_acdc,
        oor_auth_acdc,
        oor_acdc,
        tel_frames,
    })
}

struct DiamondGrantArtifacts {
    team_lead: ControlledLedger,
    team_lead_device: ControlledLedger,
    service_agent: ControlledLedger,
    alpha_grant: SerializedAcdc,
    beta_grant: SerializedAcdc,
    leaf_grant: SerializedAcdc,
    leaf_caveats: CaveatSet,
}

fn mint_diamond_capability_grants(
    ctx: &mut VleiChainContext,
) -> Result<DiamondGrantArtifacts, TestError> {
    let mut team_lead = ControlledLedger::incept_witnessed(&ctx.pool)?;
    let mut team_lead_device =
        ControlledLedger::incept_delegated_witnessed(&mut team_lead, &ctx.pool)?;
    let service_agent = ControlledLedger::incept_witnessed(&ctx.pool)?;

    let aud_alpha = synthetic_identifier(0x31)?;
    let aud_beta = synthetic_identifier(0x32)?;
    let aud_gamma = synthetic_identifier(0x33)?;

    let officer_reg = ctx.officer.issue_v1_registry(0x24, Some(&ctx.pool))?;
    ctx.tel_frames.push(officer_reg.vcp_frame);

    let oor_edge = EdgeRule::new("authority", ctx.oor_acdc.said().clone())
        .with_schema(parse_said(GLEIF_OOR_SCHEMA_SAID)?)
        .with_operator(EdgeOperator::I2I);

    let alpha_cav = CaveatSet::new(
        AudienceScope::Restricted {
            allowed: AudienceSet::from_identifiers([aud_alpha, aud_beta.clone()]),
        },
        ResourceScope::Prefixes {
            allowed: PrefixSet::from_prefixes([ResourcePrefix::parse("/orgs/acme")?]),
        },
        CeilingSet::try_from_ceilings([NumericCeiling::from_name("usd", 1_000)?])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0b0111),
            not_before_unix_s: 1_700_000_000,
            expires_at_unix_s: 1_700_086_400,
            remaining_delegation_depth: 3,
        },
    );
    let alpha_grant = build_capability_grant_acdc(
        &ctx.officer.aid,
        &officer_reg.registry_said,
        &team_lead.aid,
        &alpha_cav,
        Some(std::slice::from_ref(&oor_edge)),
    )?;
    let alpha_issuance = ctx.officer.anchor_v1_issuance(
        &officer_reg.registry_said,
        alpha_grant.said(),
        T_2026_10_01,
        Some(&ctx.pool),
    )?;
    ctx.tel_frames.push(alpha_issuance.iss_frame);

    let beta_cav = CaveatSet::new(
        AudienceScope::Restricted {
            allowed: AudienceSet::from_identifiers([aud_beta.clone(), aud_gamma]),
        },
        ResourceScope::Prefixes {
            allowed: PrefixSet::from_prefixes([
                ResourcePrefix::parse("/orgs/acme/repos")?,
                ResourcePrefix::parse("/orgs/acme/ci")?,
            ]),
        },
        CeilingSet::try_from_ceilings([
            NumericCeiling::from_name("eur", 500)?,
            NumericCeiling::from_name("usd", 800)?,
        ])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0b0011),
            not_before_unix_s: 1_700_003_600,
            expires_at_unix_s: 1_700_050_000,
            remaining_delegation_depth: 2,
        },
    );
    let beta_grant = build_capability_grant_acdc(
        &ctx.officer.aid,
        &officer_reg.registry_said,
        &team_lead.aid,
        &beta_cav,
        Some(std::slice::from_ref(&oor_edge)),
    )?;
    let beta_issuance = ctx.officer.anchor_v1_issuance(
        &officer_reg.registry_said,
        beta_grant.said(),
        T_2026_10_01,
        Some(&ctx.pool),
    )?;
    ctx.tel_frames.push(beta_issuance.iss_frame);

    let leaf = mint_diamond_leaf_grant(
        ctx,
        &mut team_lead_device,
        &service_agent.aid,
        aud_beta,
        alpha_grant.said(),
        beta_grant.said(),
    )?;

    Ok(DiamondGrantArtifacts {
        team_lead,
        team_lead_device,
        service_agent,
        alpha_grant,
        beta_grant,
        leaf_grant: leaf.acdc,
        leaf_caveats: leaf.caveats,
    })
}

struct MintedLeafGrant {
    acdc: SerializedAcdc,
    caveats: CaveatSet,
}

fn mint_diamond_leaf_grant(
    ctx: &mut VleiChainContext,
    team_lead_device: &mut ControlledLedger,
    service_agent_aid: &Identifier<'static>,
    admitted_audience: Identifier<'static>,
    alpha_grant_said: &Said<'static>,
    beta_grant_said: &Said<'static>,
) -> Result<MintedLeafGrant, TestError> {
    let dev_reg = team_lead_device.issue_v1_registry(0x25, Some(&ctx.pool))?;
    ctx.tel_frames.push(dev_reg.vcp_frame);
    let caveats = CaveatSet::new(
        AudienceScope::Restricted {
            allowed: AudienceSet::from_identifiers([admitted_audience]),
        },
        ResourceScope::Prefixes {
            allowed: PrefixSet::from_prefixes([ResourcePrefix::parse("/orgs/acme/repos")?]),
        },
        CeilingSet::try_from_ceilings([
            NumericCeiling::from_name("eur", 400)?,
            NumericCeiling::from_name("usd", 600)?,
        ])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0b0001),
            not_before_unix_s: 1_700_003_600,
            expires_at_unix_s: 1_700_040_000,
            remaining_delegation_depth: 1,
        },
    );
    let grant_schema = parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?;
    let diamond_edges = [
        EdgeRule::new("branch_a", alpha_grant_said.clone())
            .with_schema(grant_schema.clone())
            .with_operator(EdgeOperator::Di2I),
        EdgeRule::new("branch_b", beta_grant_said.clone())
            .with_schema(grant_schema)
            .with_operator(EdgeOperator::Di2I),
    ];
    let acdc = build_capability_grant_acdc(
        &team_lead_device.aid,
        &dev_reg.registry_said,
        service_agent_aid,
        &caveats,
        Some(&diamond_edges),
    )?;
    let leaf_iss = team_lead_device.anchor_v1_issuance(
        &dev_reg.registry_said,
        acdc.said(),
        T_2026_10_01,
        Some(&ctx.pool),
    )?;
    ctx.tel_frames.push(leaf_iss.iss_frame);
    Ok(MintedLeafGrant { acdc, caveats })
}

#[test]
#[cfg_attr(miri, ignore)]
fn vlei_four_hop_omitted_operator_chain_into_attenuated_capability_diamond_succeeds() -> TestOutcome
{
    let mut ctx = build_four_hop_vlei_chain()?;
    let diamond = mint_diamond_capability_grants(&mut ctx)?;

    let kels = [
        ctx.internal_root.stream_bytes(),
        ctx.external_root.stream_bytes(),
        ctx.qvi.stream_bytes(),
        ctx.legal_entity.stream_bytes(),
        ctx.officer.stream_bytes(),
        diamond.team_lead.stream_bytes(),
        diamond.team_lead_device.stream_bytes(),
        diamond.service_agent.stream_bytes(),
    ];
    let kel_refs: Vec<&[u8]> = kels.iter().map(Vec::as_slice).collect();
    let tel_refs: Vec<&[u8]> = ctx.tel_frames.iter().map(Vec::as_slice).collect();
    let chain_acdcs: [&[u8]; 6] = [
        ctx.qvi_acdc.as_bytes(),
        ctx.le_acdc.as_bytes(),
        ctx.oor_auth_acdc.as_bytes(),
        ctx.oor_acdc.as_bytes(),
        diamond.alpha_grant.as_bytes(),
        diamond.beta_grant.as_bytes(),
    ];
    let trusted_roots = TrustedRootSet::from_identifiers([
        ctx.internal_root.aid.clone(),
        ctx.external_root.aid.clone(),
    ]);

    let presentation = AuthorizationPresentation {
        leaf_acdc_json: diamond.leaf_grant.as_bytes(),
        chain_acdc_jsons: &chain_acdcs,
        kel_streams: &kel_refs,
        tel_frames: &tel_refs,
        blindable_openings: &[],
        schemas: &[],
        trusted_roots: &trusted_roots,
        custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
    };

    let verifier = Verifier::new(VerificationPolicy::gleif_vlei());
    let chain_verdict = verifier.verify_authorization_chain(&presentation, 1_700_010_000)?;
    assert_eq!(
        chain_verdict.root_issuers.as_slice(),
        std::slice::from_ref(&ctx.external_root.aid)
    );
    assert_eq!(chain_verdict.leaf_holder, diamond.service_agent.aid);
    assert_eq!(
        chain_verdict.leaf_credential_said,
        *diamond.leaf_grant.said()
    );
    assert_eq!(chain_verdict.effective_caveats, Some(diamond.leaf_caveats));

    let expected_saids: BTreeSet<String> = [
        ctx.qvi_acdc.said(),
        ctx.le_acdc.said(),
        ctx.oor_auth_acdc.said(),
        ctx.oor_acdc.said(),
        diamond.alpha_grant.said(),
        diamond.beta_grant.said(),
        diamond.leaf_grant.said(),
    ]
    .into_iter()
    .map(|said| said.to_qb64())
    .collect();
    let actual_saids: BTreeSet<String> = chain_verdict
        .authority_chain_saids
        .iter()
        .map(|said| said.to_qb64())
        .collect();
    assert_eq!(chain_verdict.authority_chain_saids.len(), 7);
    assert_eq!(actual_saids, expected_saids);

    let early = verifier.verify_authorization_chain(&presentation, 1_700_003_599);
    assert!(matches!(
        early,
        Err(AcdcVerifyError::TimeWindow(CaveatDenial::NotYetValid))
    ));
    let expired = verifier.verify_authorization_chain(&presentation, 1_700_040_000);
    assert!(matches!(
        expired,
        Err(AcdcVerifyError::TimeWindow(CaveatDenial::Expired))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn b1_legal_entity_forging_qvi_credential_with_i2i_le_edge_is_rejected() -> TestOutcome {
    let mut ctx = build_four_hop_vlei_chain()?;
    let mallory = ControlledLedger::incept_witnessed(&ctx.pool)?;

    // `legal_entity` attempts to forge a `QVI` credential (`s == GLEIF_QVI_SCHEMA_SAID`)
    // to `mallory` by attaching an `I2I` edge `"le"` pointing to its real `LegalEntity` ACDC!
    let forge_reg = ctx.legal_entity.issue_v1_registry(0x55, Some(&ctx.pool))?;
    ctx.tel_frames.push(forge_reg.vcp_frame);

    let forged_edge = EdgeRule::new("le", ctx.le_acdc.said().clone())
        .with_schema(parse_said(GLEIF_LEGAL_ENTITY_SCHEMA_SAID)?)
        .with_operator(EdgeOperator::I2I);
    let forged_qvi = build_qvi_acdc(
        &ctx.legal_entity.aid,
        &forge_reg.registry_said,
        &mallory.aid,
        SAMPLE_LEI_ENTITY,
        Some(std::slice::from_ref(&forged_edge)),
    )?;
    let forge_iss = ctx.legal_entity.anchor_v1_issuance(
        &forge_reg.registry_said,
        forged_qvi.said(),
        T_2026_10_01,
        Some(&ctx.pool),
    )?;
    ctx.tel_frames.push(forge_iss.iss_frame);

    let kels = [
        ctx.internal_root.stream_bytes(),
        ctx.external_root.stream_bytes(),
        ctx.qvi.stream_bytes(),
        ctx.legal_entity.stream_bytes(),
        mallory.stream_bytes(),
    ];
    let kel_refs: Vec<&[u8]> = kels.iter().map(Vec::as_slice).collect();
    let tel_refs: Vec<&[u8]> = ctx.tel_frames.iter().map(Vec::as_slice).collect();
    let chain_acdcs = [ctx.qvi_acdc.as_bytes(), ctx.le_acdc.as_bytes()];
    let trusted_roots = TrustedRootSet::from_identifiers([
        ctx.internal_root.aid.clone(),
        ctx.external_root.aid.clone(),
    ]);

    let presentation = AuthorizationPresentation {
        leaf_acdc_json: forged_qvi.as_bytes(),
        chain_acdc_jsons: &chain_acdcs,
        kel_streams: &kel_refs,
        tel_frames: &tel_refs,
        blindable_openings: &[],
        schemas: &[],
        trusted_roots: &trusted_roots,
        custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
    };

    let verifier = Verifier::new(VerificationPolicy::gleif_vlei());
    let outcome = verifier.verify_authorization_chain(&presentation, 1_790_000_000);
    assert!(
        matches!(outcome, Err(AcdcVerifyError::SchemaStructuralViolation)),
        "B1 QVI-forgery must fail with SchemaStructuralViolation, got {outcome:?}"
    );
    Ok(())
}

struct UntrustedLeafCorpus {
    root_targeted: SerializedAcdc,
    root_untargeted: SerializedAcdc,
    zero_edges_leaf: SerializedAcdc,
    ni2i_only_leaf: SerializedAcdc,
    omitted_untargeted_leaf: SerializedAcdc,
    tel_frames: Vec<Vec<u8>>,
}

fn mint_untrusted_authority_leaves(
    root: &mut ControlledLedger,
    mallory: &mut ControlledLedger,
    holder_aid: &Identifier<'static>,
    custom_schema_said: &Said<'static>,
) -> Result<UntrustedLeafCorpus, TestError> {
    let mut tel_frames = Vec::new();
    let root_reg = root.issue_v1_registry(0x61, None)?;
    let mallory_reg = mallory.issue_v1_registry(0x62, None)?;
    tel_frames.push(root_reg.vcp_frame);
    tel_frames.push(mallory_reg.vcp_frame);

    let dt_extra = format!(r#"{{"dt":"{T_2026_10_01}"}}"#);
    let root_targeted = AcdcBuilder::with_schema_said(root.aid.clone(), custom_schema_said.clone())
        .registry(root_reg.registry_said.clone())
        .targeted_attributes(holder_aid.clone(), Some(&dt_extra))?
        .build()?;
    tel_frames.push(
        root.anchor_v1_issuance(
            &root_reg.registry_said,
            root_targeted.said(),
            T_2026_10_01,
            None,
        )?
        .iss_frame,
    );

    let root_untargeted =
        AcdcBuilder::with_schema_said(root.aid.clone(), custom_schema_said.clone())
            .registry(root_reg.registry_said.clone())
            .untargeted_attributes(&format!(
                r#"{{"dt":"{T_2026_10_01}","statement":"public"}}"#
            ))?
            .build()?;
    tel_frames.push(
        root.anchor_v1_issuance(
            &root_reg.registry_said,
            root_untargeted.said(),
            T_2026_10_01,
            None,
        )?
        .iss_frame,
    );

    let zero_edges_leaf =
        AcdcBuilder::with_schema_said(mallory.aid.clone(), custom_schema_said.clone())
            .registry(mallory_reg.registry_said.clone())
            .targeted_attributes(holder_aid.clone(), Some(&dt_extra))?
            .build()?;
    tel_frames.push(
        mallory
            .anchor_v1_issuance(
                &mallory_reg.registry_said,
                zero_edges_leaf.said(),
                T_2026_10_01,
                None,
            )?
            .iss_frame,
    );

    let ni2i_edge = EdgeRule::new("evidence", root_targeted.said().clone())
        .with_schema(custom_schema_said.clone())
        .with_operator(EdgeOperator::Ni2I);
    let ni2i_only_leaf =
        AcdcBuilder::with_schema_said(mallory.aid.clone(), custom_schema_said.clone())
            .registry(mallory_reg.registry_said.clone())
            .targeted_attributes(holder_aid.clone(), Some(&dt_extra))?
            .edges(None, std::slice::from_ref(&ni2i_edge))?
            .build()?;
    tel_frames.push(
        mallory
            .anchor_v1_issuance(
                &mallory_reg.registry_said,
                ni2i_only_leaf.said(),
                T_2026_10_01,
                None,
            )?
            .iss_frame,
    );

    let omitted_to_untargeted_edge = EdgeRule::new("parent", root_untargeted.said().clone())
        .with_schema(custom_schema_said.clone());
    let omitted_untargeted_leaf =
        AcdcBuilder::with_schema_said(mallory.aid.clone(), custom_schema_said.clone())
            .registry(mallory_reg.registry_said.clone())
            .targeted_attributes(holder_aid.clone(), Some(&dt_extra))?
            .edges(None, std::slice::from_ref(&omitted_to_untargeted_edge))?
            .build()?;
    tel_frames.push(
        mallory
            .anchor_v1_issuance(
                &mallory_reg.registry_said,
                omitted_untargeted_leaf.said(),
                T_2026_10_01,
                None,
            )?
            .iss_frame,
    );

    Ok(UntrustedLeafCorpus {
        root_targeted,
        root_untargeted,
        zero_edges_leaf,
        ni2i_only_leaf,
        omitted_untargeted_leaf,
        tel_frames,
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn b2_untrusted_issuer_zero_edges_ni2i_only_and_omitted_op_to_untargeted_root_are_rejected()
-> TestOutcome {
    let mut root = ControlledLedger::incept_unwitnessed()?;
    let mut mallory = ControlledLedger::incept_unwitnessed()?;
    let holder = ControlledLedger::incept_unwitnessed()?;
    let trusted_roots = TrustedRootSet::from_identifiers([root.aid.clone()]);
    let verifier = Verifier::new(VerificationPolicy::standard());

    let custom_schema_said = synthetic_said(b"s4a-custom-authz-schema")?;
    let custom_schema = SaidPinnedSchema::from_said(custom_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 1] = [&custom_schema];
    let corpus =
        mint_untrusted_authority_leaves(&mut root, &mut mallory, &holder.aid, &custom_schema_said)?;

    let kels = [
        root.stream_bytes(),
        mallory.stream_bytes(),
        holder.stream_bytes(),
    ];
    let kel_refs: Vec<&[u8]> = kels.iter().map(Vec::as_slice).collect();
    let tel_refs: Vec<&[u8]> = corpus.tel_frames.iter().map(Vec::as_slice).collect();
    let chains = [
        corpus.root_targeted.as_bytes(),
        corpus.root_untargeted.as_bytes(),
    ];

    for (label, leaf_bytes) in [
        ("zero-edges", corpus.zero_edges_leaf.as_bytes()),
        ("ni2i-only", corpus.ni2i_only_leaf.as_bytes()),
        (
            "omitted-op-to-untargeted",
            corpus.omitted_untargeted_leaf.as_bytes(),
        ),
    ] {
        let presentation = AuthorizationPresentation {
            leaf_acdc_json: leaf_bytes,
            chain_acdc_jsons: &chains,
            kel_streams: &kel_refs,
            tel_frames: &tel_refs,
            blindable_openings: &[],
            schemas: &schemas,
            trusted_roots: &trusted_roots,
            custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
        };
        let outcome = verifier.verify_authorization_chain(&presentation, 1_700_000_500);
        assert!(
            matches!(outcome, Err(AcdcVerifyError::UntrustedAuthorityRoot)),
            "{label} expected UntrustedAuthorityRoot, got {outcome:?}"
        );
    }

    let untargeted_leaf_pres = AuthorizationPresentation {
        leaf_acdc_json: corpus.root_untargeted.as_bytes(),
        chain_acdc_jsons: &[],
        kel_streams: &kel_refs,
        tel_frames: &tel_refs,
        blindable_openings: &[],
        schemas: &schemas,
        trusted_roots: &trusted_roots,
        custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
    };
    assert!(matches!(
        verifier.verify_authorization_chain(&untargeted_leaf_pres, 1_700_000_500),
        Err(AcdcVerifyError::LeafNotTargeted)
    ));
    Ok(())
}

struct StrippingAndDiamondCorpus {
    parent_grant: SerializedAcdc,
    wide_parent: SerializedAcdc,
    direct_stripped_child: SerializedAcdc,
    delegated_stripped_child: SerializedAcdc,
    diamond_widened_leaf: SerializedAcdc,
    tel_frames: Vec<Vec<u8>>,
}

fn mint_stripping_and_diamond_corpus(
    root: &mut ControlledLedger,
    middle: &mut ControlledLedger,
    middle_delegate: &mut ControlledLedger,
    leaf_holder_aid: &Identifier<'static>,
    custom_schema_said: &Said<'static>,
) -> Result<StrippingAndDiamondCorpus, TestError> {
    let mut tel_frames = Vec::new();
    let root_reg = root.issue_v1_registry(0x71, None)?;
    let mid_reg = middle.issue_v1_registry(0x72, None)?;
    let del_reg = middle_delegate.issue_v1_registry(0x73, None)?;
    tel_frames.extend([root_reg.vcp_frame, mid_reg.vcp_frame, del_reg.vcp_frame]);

    let parent_cav = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Prefixes {
            allowed: PrefixSet::from_prefixes([ResourcePrefix::parse("/orgs/acme")?]),
        },
        CeilingSet::try_from_ceilings([NumericCeiling::from_name("usd", 200)?])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0b0011),
            not_before_unix_s: 1_000,
            expires_at_unix_s: 5_000,
            remaining_delegation_depth: 2,
        },
    );
    let parent_grant = build_capability_grant_acdc(
        &root.aid,
        &root_reg.registry_said,
        &middle.aid,
        &parent_cav,
        None,
    )?;
    tel_frames.push(
        root.anchor_v1_issuance(
            &root_reg.registry_said,
            parent_grant.said(),
            T_2026_10_01,
            None,
        )?
        .iss_frame,
    );

    let grant_schema = parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?;
    let dt_extra = format!(r#"{{"dt":"{T_2026_10_01}"}}"#);

    let i2i_strip_edge = EdgeRule::new("authority", parent_grant.said().clone())
        .with_schema(grant_schema.clone())
        .with_operator(EdgeOperator::I2I);
    let direct_stripped_child =
        AcdcBuilder::with_schema_said(middle.aid.clone(), custom_schema_said.clone())
            .registry(mid_reg.registry_said.clone())
            .targeted_attributes(leaf_holder_aid.clone(), Some(&dt_extra))?
            .edges(None, std::slice::from_ref(&i2i_strip_edge))?
            .build()?;
    tel_frames.push(
        middle
            .anchor_v1_issuance(
                &mid_reg.registry_said,
                direct_stripped_child.said(),
                T_2026_10_01,
                None,
            )?
            .iss_frame,
    );

    let di2i_strip_edge = EdgeRule::new("authority", parent_grant.said().clone())
        .with_schema(grant_schema.clone())
        .with_operator(EdgeOperator::Di2I);
    let delegated_stripped_child =
        AcdcBuilder::with_schema_said(middle_delegate.aid.clone(), custom_schema_said.clone())
            .registry(del_reg.registry_said.clone())
            .targeted_attributes(leaf_holder_aid.clone(), Some(&dt_extra))?
            .edges(None, std::slice::from_ref(&di2i_strip_edge))?
            .build()?;
    tel_frames.push(
        middle_delegate
            .anchor_v1_issuance(
                &del_reg.registry_said,
                delegated_stripped_child.said(),
                T_2026_10_01,
                None,
            )?
            .iss_frame,
    );

    let widened = mint_widened_diamond_pair(
        &mut WidenedDiamondMint {
            root,
            middle,
            root_registry: &root_reg.registry_said,
            mid_registry: &mid_reg.registry_said,
            tel_frames: &mut tel_frames,
        },
        leaf_holder_aid,
        &parent_cav,
        parent_grant.said(),
    )?;

    Ok(StrippingAndDiamondCorpus {
        parent_grant,
        wide_parent: widened.wide_parent,
        direct_stripped_child,
        delegated_stripped_child,
        diamond_widened_leaf: widened.diamond_widened_leaf,
        tel_frames,
    })
}

struct WidenedDiamondMint<'a> {
    root: &'a mut ControlledLedger,
    middle: &'a mut ControlledLedger,
    root_registry: &'a Said<'static>,
    mid_registry: &'a Said<'static>,
    tel_frames: &'a mut Vec<Vec<u8>>,
}

struct WidenedDiamondPair {
    wide_parent: SerializedAcdc,
    diamond_widened_leaf: SerializedAcdc,
}

fn mint_widened_diamond_pair(
    mint: &mut WidenedDiamondMint<'_>,
    leaf_holder_aid: &Identifier<'static>,
    parent_cav: &CaveatSet,
    tight_parent_said: &Said<'static>,
) -> Result<WidenedDiamondPair, TestError> {
    let grant_schema = parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?;
    let wide_cav = CaveatSet::new(
        AudienceScope::Any,
        parent_cav.resources().clone(),
        CeilingSet::try_from_ceilings([NumericCeiling::from_name("usd", 1_000)?])?,
        parent_cav.core(),
    );
    let wide_parent = build_capability_grant_acdc(
        &mint.root.aid,
        mint.root_registry,
        &mint.middle.aid,
        &wide_cav,
        None,
    )?;
    mint.tel_frames.push(
        mint.root
            .anchor_v1_issuance(mint.root_registry, wide_parent.said(), T_2026_10_01, None)?
            .iss_frame,
    );

    let diamond_widened_cav = CaveatSet::new(
        AudienceScope::Any,
        parent_cav.resources().clone(),
        CeilingSet::try_from_ceilings([NumericCeiling::from_name("usd", 500)?])?,
        CaveatCore {
            remaining_delegation_depth: 1,
            ..parent_cav.core()
        },
    );
    let diamond_edges = [
        EdgeRule::new("wide_branch", wide_parent.said().clone())
            .with_schema(grant_schema.clone())
            .with_operator(EdgeOperator::I2I),
        EdgeRule::new("tight_branch", tight_parent_said.clone())
            .with_schema(grant_schema)
            .with_operator(EdgeOperator::I2I),
    ];
    let diamond_widened_leaf = build_capability_grant_acdc(
        &mint.middle.aid,
        mint.mid_registry,
        leaf_holder_aid,
        &diamond_widened_cav,
        Some(&diamond_edges),
    )?;
    mint.tel_frames.push(
        mint.middle
            .anchor_v1_issuance(
                mint.mid_registry,
                diamond_widened_leaf.said(),
                T_2026_10_01,
                None,
            )?
            .iss_frame,
    );
    Ok(WidenedDiamondPair {
        wide_parent,
        diamond_widened_leaf,
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn caveat_stripping_across_i2i_di2i_and_diamond_widening_are_rejected() -> TestOutcome {
    let mut root = ControlledLedger::incept_unwitnessed()?;
    let mut middle = ControlledLedger::incept_unwitnessed()?;
    let mut middle_delegate = ControlledLedger::incept_delegated_unwitnessed(&mut middle)?;
    let leaf_holder = ControlledLedger::incept_unwitnessed()?;
    let trusted_roots = TrustedRootSet::from_identifiers([root.aid.clone()]);
    let verifier = Verifier::new(VerificationPolicy::standard());

    let custom_schema_said = synthetic_said(b"s4a-custom-stripping-schema")?;
    let custom_schema = SaidPinnedSchema::from_said(custom_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 1] = [&custom_schema];
    let corpus = mint_stripping_and_diamond_corpus(
        &mut root,
        &mut middle,
        &mut middle_delegate,
        &leaf_holder.aid,
        &custom_schema_said,
    )?;

    let kels = [
        root.stream_bytes(),
        middle.stream_bytes(),
        middle_delegate.stream_bytes(),
        leaf_holder.stream_bytes(),
    ];
    let kel_refs: Vec<&[u8]> = kels.iter().map(Vec::as_slice).collect();
    let tel_refs: Vec<&[u8]> = corpus.tel_frames.iter().map(Vec::as_slice).collect();

    for stripped_leaf in [
        corpus.direct_stripped_child.as_bytes(),
        corpus.delegated_stripped_child.as_bytes(),
    ] {
        let strip_pres = AuthorizationPresentation {
            leaf_acdc_json: stripped_leaf,
            chain_acdc_jsons: &[corpus.parent_grant.as_bytes()],
            kel_streams: &kel_refs,
            tel_frames: &tel_refs,
            blindable_openings: &[],
            schemas: &schemas,
            trusted_roots: &trusted_roots,
            custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
        };
        assert!(matches!(
            verifier.verify_authorization_chain(&strip_pres, 2_000),
            Err(AcdcVerifyError::CaveatsStripped)
        ));
    }

    let diamond_pres = AuthorizationPresentation {
        leaf_acdc_json: corpus.diamond_widened_leaf.as_bytes(),
        chain_acdc_jsons: &[
            corpus.wide_parent.as_bytes(),
            corpus.parent_grant.as_bytes(),
        ],
        kel_streams: &kel_refs,
        tel_frames: &tel_refs,
        blindable_openings: &[],
        schemas: &[],
        trusted_roots: &trusted_roots,
        custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
    };
    assert!(matches!(
        verifier.verify_authorization_chain(&diamond_pres, 2_000),
        Err(AcdcVerifyError::Attenuation(
            AttenuationViolation::AuthorityWidened
        ))
    ));
    Ok(())
}

fn assert_v1_revocation_withholding_and_signature_budget(
    verifier: &Verifier,
    parent_cav: &CaveatSet,
) -> TestOutcome {
    let mut root = ControlledLedger::incept_unwitnessed()?;
    let mut middle = ControlledLedger::incept_unwitnessed()?;
    let leaf_holder = ControlledLedger::incept_unwitnessed()?;
    let trusted_roots = TrustedRootSet::from_identifiers([root.aid.clone()]);

    let root_reg = root.issue_v1_registry(0x75, None)?;
    let mid_reg = middle.issue_v1_registry(0x76, None)?;
    let parent_grant = build_capability_grant_acdc(
        &root.aid,
        &root_reg.registry_said,
        &middle.aid,
        parent_cav,
        None,
    )?;
    let parent_iss = root.anchor_v1_issuance(
        &root_reg.registry_said,
        parent_grant.said(),
        T_2026_10_01,
        None,
    )?;

    let edge = EdgeRule::new("authority", parent_grant.said().clone())
        .with_schema(parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?)
        .with_operator(EdgeOperator::I2I);
    let child_cav = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        CeilingSet::try_from_ceilings([NumericCeiling::from_name("usd", 100)?])?,
        CaveatCore {
            remaining_delegation_depth: 1,
            ..parent_cav.core()
        },
    );
    let valid_child = build_capability_grant_acdc(
        &middle.aid,
        &mid_reg.registry_said,
        &leaf_holder.aid,
        &child_cav,
        Some(std::slice::from_ref(&edge)),
    )?;
    let valid_child_iss = middle.anchor_v1_issuance(
        &mid_reg.registry_said,
        valid_child.said(),
        T_2026_10_01,
        None,
    )?;

    let kels_pre = [
        root.stream_bytes(),
        middle.stream_bytes(),
        leaf_holder.stream_bytes(),
    ];
    let kel_refs_pre: Vec<&[u8]> = kels_pre.iter().map(Vec::as_slice).collect();
    let base_tels = [
        root_reg.vcp_frame.as_slice(),
        mid_reg.vcp_frame.as_slice(),
        parent_iss.iss_frame.as_slice(),
        valid_child_iss.iss_frame.as_slice(),
    ];
    let valid_pres = AuthorizationPresentation {
        leaf_acdc_json: valid_child.as_bytes(),
        chain_acdc_jsons: &[parent_grant.as_bytes()],
        kel_streams: &kel_refs_pre,
        tel_frames: &base_tels,
        blindable_openings: &[],
        schemas: &[],
        trusted_roots: &trusted_roots,
        custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
    };
    assert!(
        verifier
            .verify_authorization_chain(&valid_pres, 2_000)
            .is_ok()
    );

    let tight_budget_verifier =
        Verifier::new(VerificationPolicy::standard().max_signature_verifications(2));
    assert!(matches!(
        tight_budget_verifier.verify_authorization_chain(&valid_pres, 2_000),
        Err(AcdcVerifyError::Kel(
            VerifyError::SignatureVerificationLimitExceeded { limit: 2 }
        ))
    ));

    let parent_rev_frame = root.anchor_v1_revocation(
        &root_reg.registry_said,
        parent_grant.said(),
        parent_iss.iss_event.said(),
        T_2026_10_02,
        None,
    )?;
    let kels_post_rev = [
        root.stream_bytes(),
        middle.stream_bytes(),
        leaf_holder.stream_bytes(),
    ];
    assert_v1_post_revocation_and_withholding(
        verifier,
        &valid_pres,
        &kels_post_rev,
        &base_tels,
        &parent_rev_frame,
    );
    Ok(())
}

fn assert_v1_post_revocation_and_withholding(
    verifier: &Verifier,
    valid_pres: &AuthorizationPresentation<'_>,
    kels_post_rev: &[Vec<u8>; 3],
    base_tels: &[&[u8]],
    parent_rev_frame: &[u8],
) {
    let kel_refs_post: Vec<&[u8]> = kels_post_rev.iter().map(Vec::as_slice).collect();
    let mut tels_with_rev = base_tels.to_vec();
    tels_with_rev.push(parent_rev_frame);

    assert!(matches!(
        verifier.verify_authorization_chain(
            &AuthorizationPresentation {
                kel_streams: &kel_refs_post,
                tel_frames: &tels_with_rev,
                ..*valid_pres
            },
            2_000,
        ),
        Err(AcdcVerifyError::CredentialGraph(_))
    ));

    // Security Upgrade A2 (V1 revocation withholding): `kel_refs_post` seals `(parent_grant.said(), sn=1)`,
    // so presenting ONLY `base_tels` (withholding `parent_rev_frame`) MUST fail closed!
    let withheld_v1_rev = verifier.verify_authorization_chain(
        &AuthorizationPresentation {
            kel_streams: &kel_refs_post,
            tel_frames: base_tels,
            ..*valid_pres
        },
        2_000,
    );
    assert!(
        matches!(
            withheld_v1_rev,
            Err(AcdcVerifyError::CredentialGraph(
                CredentialVerificationError::Status(CredentialError::MissingCredentialState)
            ))
        ),
        "withholding V1 rev frame sealed in issuer KEL must fail with MissingCredentialState, got {withheld_v1_rev:?}"
    );
}

fn assert_blindable_revocation_and_withholding(
    verifier: &Verifier,
    parent_cav: &CaveatSet,
) -> TestOutcome {
    let mut blind_root = ControlledLedger::incept_unwitnessed()?;
    let leaf_holder = ControlledLedger::incept_unwitnessed()?;
    let rip = BlindableRegistryInceptionBuilder::new(
        blind_root.aid.clone(),
        salt_nonce(0x79)?,
        T_2026_10_01,
    )
    .build()?;
    let blind_reg = rip.said().clone();
    let blind_grant = build_capability_grant_acdc(
        &blind_root.aid,
        &blind_reg,
        &leaf_holder.aid,
        parent_cav,
        None,
    )?;
    let upd_issued =
        BoundStateUpdateBuilder::new(blind_reg.clone(), 1, blind_reg.clone(), T_2026_10_01)
            .acdc(blind_grant.said().clone())
            .state(TransactionState::new(Cow::Borrowed("issued"))?)
            .build()?;
    let upd_revoked = BoundStateUpdateBuilder::new(
        blind_reg.clone(),
        2,
        upd_issued.said().clone(),
        T_2026_10_02,
    )
    .acdc(blind_grant.said().clone())
    .state(TransactionState::new(Cow::Borrowed("revoked"))?)
    .build()?;

    // Step 1: First anchor ONLY `[rip (sn=0), upd_issued (sn=1)]` -> `blind_root_kel_pre`
    let anchor_pre = blind_root.append_interaction(
        vec![
            registry_event_seal(&blind_reg, 0, rip.said()),
            registry_event_seal(&blind_reg, 1, upd_issued.said()),
        ],
        None,
    )?;
    let blind_root_kel_pre = blind_root.stream_bytes();
    let rip_f = blind_root.sign_blindable_frame(&rip, &anchor_pre)?;
    let upd1_f = blind_root.sign_blindable_frame(&upd_issued, &anchor_pre)?;

    let blind_roots = TrustedRootSet::from_identifiers([blind_root.aid.clone()]);
    let holder_kel = leaf_holder.stream_bytes();
    let blind_kels_pre: [&[u8]; 2] = [&blind_root_kel_pre, &holder_kel];
    let active_blind_tels: [&[u8]; 2] = [&rip_f, &upd1_f];
    let active_blind_pres = AuthorizationPresentation {
        leaf_acdc_json: blind_grant.as_bytes(),
        chain_acdc_jsons: &[],
        kel_streams: &blind_kels_pre,
        tel_frames: &active_blind_tels,
        blindable_openings: &[],
        schemas: &[],
        trusted_roots: &blind_roots,
        custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
    };
    assert!(
        verifier
            .verify_authorization_chain(&active_blind_pres, 2_000)
            .is_ok()
    );

    // Step 2: Anchor `upd_revoked (sn=2)` in a second `ixn` -> `blind_root_kel_post`
    let anchor_post = blind_root.append_interaction(
        vec![registry_event_seal(&blind_reg, 2, upd_revoked.said())],
        None,
    )?;
    let blind_root_kel_post = blind_root.stream_bytes();
    let upd2_f = blind_root.sign_blindable_frame(&upd_revoked, &anchor_post)?;
    let blind_kels_post: [&[u8]; 2] = [&blind_root_kel_post, &holder_kel];

    let revoked_blind_tels: [&[u8]; 3] = [&rip_f, &upd1_f, &upd2_f];
    assert!(matches!(
        verifier.verify_authorization_chain(
            &AuthorizationPresentation {
                kel_streams: &blind_kels_post,
                tel_frames: &revoked_blind_tels,
                ..active_blind_pres
            },
            2_000,
        ),
        Err(AcdcVerifyError::CredentialGraph(_))
    ));

    // Security Upgrade A1 (Blindable update withholding): `blind_root_kel_post` seals `(blind_reg, sn=2)`,
    // so presenting ONLY `[&rip_f, &upd1_f]` (withholding `upd2_f`) MUST fail closed!
    let withheld_blind_upd = verifier.verify_authorization_chain(
        &AuthorizationPresentation {
            kel_streams: &blind_kels_post,
            tel_frames: &active_blind_tels,
            ..active_blind_pres
        },
        2_000,
    );
    assert!(
        matches!(
            withheld_blind_upd,
            Err(AcdcVerifyError::CredentialGraph(
                CredentialVerificationError::Status(CredentialError::MissingCredentialState)
            ))
        ),
        "withholding blindable upd frame sealed in issuer KEL must fail with MissingCredentialState, got {withheld_blind_upd:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn authorization_chain_v1_and_blindable_revocation_and_shared_signature_budget() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let parent_cav = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        CeilingSet::try_from_ceilings([NumericCeiling::from_name("usd", 200)?])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0b0011),
            not_before_unix_s: 1_000,
            expires_at_unix_s: 5_000,
            remaining_delegation_depth: 2,
        },
    );
    assert_v1_revocation_withholding_and_signature_budget(&verifier, &parent_cav)?;
    assert_blindable_revocation_and_withholding(&verifier, &parent_cav)?;
    Ok(())
}

// ===========================================================================
// 4. `Verifier::verify_dossier` (Oct 2026 `ToIP` Dossier, `H2`, `M1`)
// ===========================================================================

fn append_v1_dossier_evidentia(
    issuer: &mut ControlledLedger,
    schema_said: &Said<'static>,
    count: usize,
    tel_frames: &mut Vec<Vec<u8>>,
    evidentia: &mut Vec<SerializedAcdc>,
) -> TestOutcome {
    let v1_reg = issuer.issue_v1_registry(0x81, None)?;
    tel_frames.push(v1_reg.vcp_frame);
    for idx in 0..count {
        let attrs = format!(r#"{{"dt":"{T_2026_10_01}","slot":{idx}}}"#);
        let ev = AcdcBuilder::with_schema_said(issuer.aid.clone(), schema_said.clone())
            .registry(v1_reg.registry_said.clone())
            .untargeted_attributes(&attrs)?
            .build()?;
        let iss =
            issuer.anchor_v1_issuance(&v1_reg.registry_said, ev.said(), T_2026_10_01, None)?;
        tel_frames.push(iss.iss_frame);
        evidentia.push(ev);
    }
    Ok(())
}

fn append_disclosed_blindable_evidentia(
    issuer: &mut ControlledLedger,
    schema_said: &Said<'static>,
    start_slot: usize,
    count: usize,
    tel_frames: &mut Vec<Vec<u8>>,
    evidentia: &mut Vec<SerializedAcdc>,
) -> TestOutcome {
    let rip =
        BlindableRegistryInceptionBuilder::new(issuer.aid.clone(), salt_nonce(0x82)?, T_2026_10_01)
            .build()?;
    let reg_said = rip.said().clone();
    let mut seals = vec![registry_event_seal(&reg_said, 0, rip.said())];
    let mut updates = Vec::with_capacity(count);
    let mut prior = reg_said.clone();

    for step in 0..count {
        let sn = u128::try_from(step + 1)?;
        let slot = start_slot + step;
        let attrs = format!(r#"{{"dt":"{T_2026_10_01}","slot":{slot}}}"#);
        let ev = AcdcBuilder::with_schema_said(issuer.aid.clone(), schema_said.clone())
            .registry(reg_said.clone())
            .untargeted_attributes(&attrs)?
            .build()?;
        let upd = BoundStateUpdateBuilder::new(reg_said.clone(), sn, prior, T_2026_10_01)
            .acdc(ev.said().clone())
            .state(TransactionState::new(Cow::Borrowed("issued"))?)
            .build()?;
        seals.push(registry_event_seal(&reg_said, sn, upd.said()));
        prior = upd.said().clone();
        updates.push(upd);
        evidentia.push(ev);
    }
    let anchor = issuer.append_interaction(seals, None)?;
    tel_frames.push(issuer.sign_blindable_frame(&rip, &anchor)?);
    for upd in &updates {
        tel_frames.push(issuer.sign_blindable_frame(upd, &anchor)?);
    }
    Ok(())
}

fn append_blinded_bup_evidentum(
    issuer: &mut ControlledLedger,
    schema_said: &Said<'static>,
    slot: usize,
    tel_frames: &mut Vec<Vec<u8>>,
    openings: &mut Vec<BlidAttributeBlock<'static>>,
    evidentia: &mut Vec<SerializedAcdc>,
) -> TestOutcome {
    let rip =
        BlindableRegistryInceptionBuilder::new(issuer.aid.clone(), salt_nonce(0x83)?, T_2026_10_01)
            .build()?;
    let blid_reg = rip.said().clone();
    let ev = AcdcBuilder::with_schema_said(issuer.aid.clone(), schema_said.clone())
        .registry(blid_reg.clone())
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","slot":{slot}}}"#))?
        .build()?;
    let salt_matter = Salt::from_qb64("0ABibGluZHNhbHQwMDAwMDAx")?;
    let blinded_block = BlindingSalt::new(&salt_matter).blind(
        Number::new(1),
        TransactionDisclosure {
            acdc: Some(ev.said().clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        None,
    )?;
    let blid = blinded_block.blid(DigestCode::Blake3_256)?;
    let bup =
        BlindedStateUpdateBuilder::new(blid_reg.clone(), 1, blid_reg.clone(), T_2026_10_01, blid)
            .build()?;
    let anchor = issuer.append_interaction(
        vec![
            registry_event_seal(&blid_reg, 0, rip.said()),
            registry_event_seal(&blid_reg, 1, bup.said()),
        ],
        None,
    )?;
    tel_frames.push(issuer.sign_blindable_frame(&rip, &anchor)?);
    tel_frames.push(issuer.sign_blindable_frame(&bup, &anchor)?);
    openings.push(blinded_block);
    evidentia.push(ev);
    Ok(())
}

fn append_unregistered_sealed_evidentia(
    issuer: &mut ControlledLedger,
    schema_said: &Said<'static>,
    start_slot: usize,
    count: usize,
    evidentia: &mut Vec<SerializedAcdc>,
) -> TestOutcome {
    let mut seals = Vec::with_capacity(count);
    for offset in 0..count {
        let slot = start_slot + offset;
        let attrs = format!(r#"{{"dt":"{T_2026_10_01}","slot":{slot}}}"#);
        let ev = AcdcBuilder::with_schema_said(issuer.aid.clone(), schema_said.clone())
            .untargeted_attributes(&attrs)?
            .build()?;
        seals.push(Seal::Digest {
            d: ev.said().clone(),
        });
        evidentia.push(ev);
    }
    issuer.append_interaction(seals, None)?;
    Ok(())
}

fn build_sealed_ten_edge_dossier(
    curator: &mut ControlledLedger,
    dossier_schema_said: Said<'static>,
    evidentum_schema_said: &Said<'static>,
    evidentia: &[SerializedAcdc],
) -> Result<SerializedAcdc, TestError> {
    let edges: Vec<EdgeRule<'static>> = evidentia
        .iter()
        .enumerate()
        .map(|(idx, ev)| {
            EdgeRule::new(format!("ev_{idx}"), ev.said().clone())
                .with_schema(evidentum_schema_said.clone())
                .with_operator(EdgeOperator::Ni2I)
        })
        .collect();
    let root_dossier = AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said)
        .untargeted_attributes(&format!(
            r#"{{"dt":"{T_2026_10_02}","title":"ten-edge-dossier"}}"#
        ))?
        .edges(None, &edges)?
        .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: root_dossier.said().clone(),
        }],
        None,
    )?;
    Ok(root_dossier)
}

#[test]
#[cfg_attr(miri, ignore)]
fn dossier_ten_edge_mixed_v1_blindable_and_kel_sealed_unregistered_succeeds() -> TestOutcome {
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut evidence_issuer = ControlledLedger::incept_unwitnessed()?;
    let verifier = Verifier::new(VerificationPolicy::standard());

    let dossier_schema_said = synthetic_said(b"s4a-toip-dossier-root-schema")?;
    let evidentum_schema_said = synthetic_said(b"s4a-toip-evidentum-schema")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let evidentum_schema = SaidPinnedSchema::from_said(evidentum_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 2] = [&dossier_schema, &evidentum_schema];

    let mut evidentia: Vec<SerializedAcdc> = Vec::with_capacity(10);
    let mut tel_frames: Vec<Vec<u8>> = Vec::new();
    let mut blindable_openings: Vec<BlidAttributeBlock<'static>> = Vec::new();

    append_v1_dossier_evidentia(
        &mut evidence_issuer,
        &evidentum_schema_said,
        4,
        &mut tel_frames,
        &mut evidentia,
    )?;
    append_disclosed_blindable_evidentia(
        &mut evidence_issuer,
        &evidentum_schema_said,
        4,
        2,
        &mut tel_frames,
        &mut evidentia,
    )?;
    append_blinded_bup_evidentum(
        &mut evidence_issuer,
        &evidentum_schema_said,
        6,
        &mut tel_frames,
        &mut blindable_openings,
        &mut evidentia,
    )?;
    append_unregistered_sealed_evidentia(
        &mut evidence_issuer,
        &evidentum_schema_said,
        7,
        3,
        &mut evidentia,
    )?;
    assert_eq!(evidentia.len(), 10);
    assert!(evidentia.len() > MAX_EDGES_PER_ACDC);

    let root_dossier = build_sealed_ten_edge_dossier(
        &mut curator,
        dossier_schema_said,
        &evidentum_schema_said,
        &evidentia,
    )?;

    let evidentia_refs: Vec<&[u8]> = evidentia.iter().map(SerializedAcdc::as_bytes).collect();
    let curator_kel = curator.stream_bytes();
    let issuer_kel = evidence_issuer.stream_bytes();
    let kel_refs: [&[u8]; 2] = [&curator_kel, &issuer_kel];
    let tel_refs: Vec<&[u8]> = tel_frames.iter().map(Vec::as_slice).collect();

    let presentation = DossierPresentation {
        root_dossier_json: root_dossier.as_bytes(),
        evidentia_acdc_jsons: &evidentia_refs,
        kel_streams: &kel_refs,
        tel_frames: &tel_refs,
        blindable_openings: &blindable_openings,
        schemas: &schemas,
        custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
        freshness_rules: &[],
        derivative: None,
    };

    let eval_time = UtcTimestamp::parse(T_2026_10_05)?;
    let outcome =
        verifier.verify_dossier(&presentation, DossierHorizon::CurrentHead { eval_time })?;
    let DossierOutcome::Valid(dossier_verdict) = outcome else {
        return Err(format!("expected DossierOutcome::Valid, got {outcome:?}").into());
    };
    assert_eq!(dossier_verdict.dossier_said, *root_dossier.said());
    assert_eq!(dossier_verdict.curator_aid, curator.aid);
    assert_eq!(dossier_verdict.evidentia_saids.len(), 10);
    for ev in &evidentia {
        assert!(dossier_verdict.evidentia_saids.contains(ev.said()));
    }

    let rejected_custom = verifier.verify_dossier(
        &DossierPresentation {
            custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
            ..presentation
        },
        DossierHorizon::CurrentHead { eval_time },
    );
    assert!(matches!(
        rejected_custom,
        Err(DossierVerifyError::UnverifiedCustomSchema)
    ));
    Ok(())
}

struct NegativeDossierCorpus {
    anchored_ev: SerializedAcdc,
    unanchored_ev: SerializedAcdc,
    targeted_root: SerializedAcdc,
    missing_edge_schema_root: SerializedAcdc,
    unanchored_root: SerializedAcdc,
    root_with_unanchored_ev: SerializedAcdc,
}

fn build_negative_dossier_corpus(
    curator: &mut ControlledLedger,
    ev_issuer: &mut ControlledLedger,
    target_subject_aid: &Identifier<'static>,
    dossier_schema_said: &Said<'static>,
    ev_schema_said: &Said<'static>,
) -> Result<NegativeDossierCorpus, TestError> {
    let anchored_ev = AcdcBuilder::with_schema_said(ev_issuer.aid.clone(), ev_schema_said.clone())
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","kind":"anchored"}}"#))?
        .build()?;
    ev_issuer.append_interaction(
        vec![Seal::Digest {
            d: anchored_ev.said().clone(),
        }],
        None,
    )?;

    let unanchored_ev =
        AcdcBuilder::with_schema_said(ev_issuer.aid.clone(), ev_schema_said.clone())
            .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","kind":"unanchored"}}"#))?
            .build()?;

    let valid_edge = EdgeRule::new("ev_0", anchored_ev.said().clone())
        .with_schema(ev_schema_said.clone())
        .with_operator(EdgeOperator::Ni2I);

    let dt_oct2 = format!(r#"{{"dt":"{T_2026_10_02}"}}"#);
    let targeted_root =
        AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said.clone())
            .targeted_attributes(target_subject_aid.clone(), Some(&dt_oct2))?
            .edges(None, std::slice::from_ref(&valid_edge))?
            .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: targeted_root.said().clone(),
        }],
        None,
    )?;

    let schemaless_edge =
        EdgeRule::new("ev_0", anchored_ev.said().clone()).with_operator(EdgeOperator::Ni2I);
    let missing_edge_schema_root =
        AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said.clone())
            .untargeted_attributes(&dt_oct2)?
            .edges(None, std::slice::from_ref(&schemaless_edge))?
            .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: missing_edge_schema_root.said().clone(),
        }],
        None,
    )?;

    let unanchored_root =
        AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said.clone())
            .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_02}","unsealed":true}}"#))?
            .edges(None, std::slice::from_ref(&valid_edge))?
            .build()?;

    let unanchored_ev_edge = EdgeRule::new("ev_unanchored", unanchored_ev.said().clone())
        .with_schema(ev_schema_said.clone())
        .with_operator(EdgeOperator::Ni2I);
    let root_with_unanchored_ev =
        AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said.clone())
            .untargeted_attributes(&dt_oct2)?
            .edges(None, std::slice::from_ref(&unanchored_ev_edge))?
            .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: root_with_unanchored_ev.said().clone(),
        }],
        None,
    )?;

    Ok(NegativeDossierCorpus {
        anchored_ev,
        unanchored_ev,
        targeted_root,
        missing_edge_schema_root,
        unanchored_root,
        root_with_unanchored_ev,
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn dossier_targeted_root_missing_edge_schema_and_h2_unanchored_unregistered_attacks_fail()
-> TestOutcome {
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut ev_issuer = ControlledLedger::incept_unwitnessed()?;
    let target_subject = ControlledLedger::incept_unwitnessed()?;
    let verifier = Verifier::new(VerificationPolicy::standard());

    let dossier_schema_said = synthetic_said(b"s4a-dossier-neg-root")?;
    let ev_schema_said = synthetic_said(b"s4a-dossier-neg-ev")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let ev_schema = SaidPinnedSchema::from_said(ev_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 2] = [&dossier_schema, &ev_schema];

    let corpus = build_negative_dossier_corpus(
        &mut curator,
        &mut ev_issuer,
        &target_subject.aid,
        &dossier_schema_said,
        &ev_schema_said,
    )?;

    let kels = [
        curator.stream_bytes(),
        ev_issuer.stream_bytes(),
        target_subject.stream_bytes(),
    ];
    let kel_refs: Vec<&[u8]> = kels.iter().map(Vec::as_slice).collect();
    let ev_refs = [
        corpus.anchored_ev.as_bytes(),
        corpus.unanchored_ev.as_bytes(),
    ];
    let horizon = DossierHorizon::CurrentHead {
        eval_time: UtcTimestamp::parse(T_2026_10_05)?,
    };

    let base_pres = DossierPresentation {
        root_dossier_json: corpus.targeted_root.as_bytes(),
        evidentia_acdc_jsons: &ev_refs,
        kel_streams: &kel_refs,
        tel_frames: &[],
        blindable_openings: &[],
        schemas: &schemas,
        custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
        freshness_rules: &[],
        derivative: None,
    };

    assert!(matches!(
        verifier.verify_dossier(&base_pres, horizon),
        Err(DossierVerifyError::RootMustBeUntargeted)
    ));
    assert!(matches!(
        verifier.verify_dossier(
            &DossierPresentation {
                root_dossier_json: corpus.missing_edge_schema_root.as_bytes(),
                ..base_pres
            },
            horizon,
        ),
        Err(DossierVerifyError::MissingEdgeSchema)
    ));

    let unanchored_root_out = verifier.verify_dossier(
        &DossierPresentation {
            root_dossier_json: corpus.unanchored_root.as_bytes(),
            ..base_pres
        },
        horizon,
    );
    assert!(matches!(
        &unanchored_root_out,
        Err(DossierVerifyError::UnanchoredUnregisteredNode { said })
            if said == corpus.unanchored_root.said()
    ));

    let unanchored_ev_out = verifier.verify_dossier(
        &DossierPresentation {
            root_dossier_json: corpus.root_with_unanchored_ev.as_bytes(),
            ..base_pres
        },
        horizon,
    );
    assert!(matches!(
        &unanchored_ev_out,
        Err(DossierVerifyError::UnanchoredUnregisteredNode { said })
            if said == corpus.unanchored_ev.said()
    ));
    Ok(())
}

fn assert_timeless_evidentum_indeterminate_at_reference_time(
    verifier: &Verifier,
    dossier_schema_said: &Said<'static>,
    ev_schema_said: &Said<'static>,
    schemas: &[&dyn CredentialSchema],
) -> TestOutcome {
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut ev_issuer = ControlledLedger::incept_unwitnessed()?;

    let timeless_ev = AcdcBuilder::with_schema_said(ev_issuer.aid.clone(), ev_schema_said.clone())
        .untargeted_attributes(r#"{"claim":"sealed-without-dt"}"#)?
        .build()?;
    ev_issuer.append_interaction(
        vec![Seal::Digest {
            d: timeless_ev.said().clone(),
        }],
        None,
    )?;
    let timeless_edge = EdgeRule::new("ev_timeless", timeless_ev.said().clone())
        .with_schema(ev_schema_said.clone())
        .with_operator(EdgeOperator::Ni2I);
    let timeless_dossier =
        AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said.clone())
            .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}"}}"#))?
            .edges(None, std::slice::from_ref(&timeless_edge))?
            .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: timeless_dossier.said().clone(),
        }],
        None,
    )?;

    let curator_kel = curator.stream_bytes();
    let issuer_kel = ev_issuer.stream_bytes();
    let kel_refs: [&[u8]; 2] = [&curator_kel, &issuer_kel];
    let timeless_out = verifier.verify_dossier(
        &DossierPresentation {
            root_dossier_json: timeless_dossier.as_bytes(),
            evidentia_acdc_jsons: &[timeless_ev.as_bytes()],
            kel_streams: &kel_refs,
            tel_frames: &[],
            blindable_openings: &[],
            schemas,
            custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
            freshness_rules: &[],
            derivative: None,
        },
        DossierHorizon::AtReferenceTime {
            reference_time: UtcTimestamp::parse(T_2026_10_05)?,
        },
    )?;
    assert_eq!(
        timeless_out,
        DossierOutcome::Indeterminate(IndeterminateReason::MissingTemporalAnchor {
            credential_said: timeless_ev.said().clone(),
        })
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn m1_dossier_reference_time_horizon_temporal_anchors_and_historical_revocation() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let dossier_schema_said = synthetic_said(b"s4a-m1-dossier-schema")?;
    let ev_schema_said = synthetic_said(b"s4a-m1-ev-schema")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let ev_schema = SaidPinnedSchema::from_said(ev_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 2] = [&dossier_schema, &ev_schema];

    assert_timeless_evidentum_indeterminate_at_reference_time(
        &verifier,
        &dossier_schema_said,
        &ev_schema_said,
        &schemas,
    )?;

    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut ev_issuer = ControlledLedger::incept_unwitnessed()?;
    let reg = ev_issuer.issue_v1_registry(0x91, None)?;
    let timed_ev = AcdcBuilder::with_schema_said(ev_issuer.aid.clone(), ev_schema_said.clone())
        .registry(reg.registry_said.clone())
        .untargeted_attributes(&format!(
            r#"{{"dt":"{T_2026_10_02}","claim":"historical"}}"#
        ))?
        .build()?;
    let iss =
        ev_issuer.anchor_v1_issuance(&reg.registry_said, timed_ev.said(), T_2026_10_02, None)?;
    let rev_f = ev_issuer.anchor_v1_revocation(
        &reg.registry_said,
        timed_ev.said(),
        iss.iss_event.said(),
        T_2026_10_08,
        None,
    )?;

    let timed_edge = EdgeRule::new("ev_timed", timed_ev.said().clone())
        .with_schema(ev_schema_said)
        .with_operator(EdgeOperator::Ni2I);
    let timed_dossier = AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said)
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_02}"}}"#))?
        .edges(None, std::slice::from_ref(&timed_edge))?
        .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: timed_dossier.said().clone(),
        }],
        None,
    )?;

    let curator_kel = curator.stream_bytes();
    let issuer_kel = ev_issuer.stream_bytes();
    let kel_refs: [&[u8]; 2] = [&curator_kel, &issuer_kel];
    let tel_refs: [&[u8]; 3] = [&reg.vcp_frame, &iss.iss_frame, &rev_f];
    let timed_pres = DossierPresentation {
        root_dossier_json: timed_dossier.as_bytes(),
        evidentia_acdc_jsons: &[timed_ev.as_bytes()],
        kel_streams: &kel_refs,
        tel_frames: &tel_refs,
        blindable_openings: &[],
        schemas: &schemas,
        custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
        freshness_rules: &[],
        derivative: None,
    };
    assert_historical_revocation_horizons(&verifier, &timed_pres)
}

fn assert_historical_revocation_horizons(
    verifier: &Verifier,
    timed_pres: &DossierPresentation<'_>,
) -> TestOutcome {
    assert!(matches!(
        verifier.verify_dossier(
            timed_pres,
            DossierHorizon::AtReferenceTime {
                reference_time: UtcTimestamp::parse(T_2026_10_01)?,
            },
        ),
        Err(DossierVerifyError::TemporalViolation)
    ));
    assert!(matches!(
        verifier.verify_dossier(
            timed_pres,
            DossierHorizon::AtReferenceTime {
                reference_time: UtcTimestamp::parse(T_2026_10_05)?,
            },
        )?,
        DossierOutcome::Valid(_)
    ));

    for revoked_horizon in [T_2026_10_08, T_2026_10_09] {
        assert!(matches!(
            verifier.verify_dossier(
                timed_pres,
                DossierHorizon::AtReferenceTime {
                    reference_time: UtcTimestamp::parse(revoked_horizon)?,
                },
            ),
            Err(DossierVerifyError::RevokedAtHorizon)
        ));
    }
    let current_head_revoked = verifier.verify_dossier(
        timed_pres,
        DossierHorizon::CurrentHead {
            eval_time: UtcTimestamp::parse(T_2026_10_10)?,
        },
    );
    assert!(
        matches!(
            current_head_revoked,
            Err(DossierVerifyError::RevokedAtHorizon)
        ),
        "CurrentHead on revoked evidentum must fail with RevokedAtHorizon, got {current_head_revoked:?}"
    );
    Ok(())
}

fn assert_citation_derivative_cases(
    verifier: &Verifier,
    base_pres: &DossierPresentation<'_>,
    root_dossier_said: &Said<'static>,
    horizon: DossierHorizon,
) -> TestOutcome {
    let citer = ControlledLedger::incept_unwitnessed()?;
    let citer_verified_kel: VerifiedKel = verifier.verify_kel_stream(&citer.stream_bytes())?;

    let valid_citation =
        build_signed_derivative_exn(&citer, "/dossier/citation", root_dossier_said)?;
    let citation_ok = verifier.verify_dossier(
        &DossierPresentation {
            freshness_rules: &[],
            derivative: Some(DossierDerivative::Citation {
                signed_exn: &valid_citation,
                signer_kel: &citer_verified_kel,
            }),
            ..*base_pres
        },
        horizon,
    )?;
    assert!(matches!(citation_ok, DossierOutcome::Valid(_)));

    let wrong_said = synthetic_said(b"wrong-dossier-said")?;
    let wrong_citation = build_signed_derivative_exn(&citer, "/dossier/citation", &wrong_said)?;
    assert!(matches!(
        verifier.verify_dossier(
            &DossierPresentation {
                freshness_rules: &[],
                derivative: Some(DossierDerivative::Citation {
                    signed_exn: &wrong_citation,
                    signer_kel: &citer_verified_kel,
                }),
                ..*base_pres
            },
            horizon,
        ),
        Err(DossierVerifyError::DerivativeMismatch)
    ));

    let mut tampered_citation = valid_citation;
    flip_last_signature_byte(&mut tampered_citation);
    assert!(matches!(
        verifier.verify_dossier(
            &DossierPresentation {
                freshness_rules: &[],
                derivative: Some(DossierDerivative::Citation {
                    signed_exn: &tampered_citation,
                    signer_kel: &citer_verified_kel,
                }),
                ..*base_pres
            },
            horizon,
        ),
        Err(DossierVerifyError::DerivativeMismatch | DossierVerifyError::Kel(_))
    ));
    Ok(())
}

fn assert_token_binding_derivative_cases(
    verifier: &Verifier,
    base_pres: &DossierPresentation<'_>,
    root_dossier_said: &Said<'static>,
    horizon: DossierHorizon,
) -> TestOutcome {
    let presenter = ControlledLedger::incept_unwitnessed()?;
    let imposter = ControlledLedger::incept_unwitnessed()?;
    let presenter_verified_kel: VerifiedKel =
        verifier.verify_kel_stream(&presenter.stream_bytes())?;

    let valid_binding =
        build_signed_derivative_exn(&presenter, "/dossier/token-binding", root_dossier_said)?;
    let binding_ok = verifier.verify_dossier(
        &DossierPresentation {
            freshness_rules: &[],
            derivative: Some(DossierDerivative::TokenBinding {
                signed_binding_exn: &valid_binding,
                presenter_kel: &presenter_verified_kel,
            }),
            ..*base_pres
        },
        horizon,
    )?;
    assert!(matches!(binding_ok, DossierOutcome::Valid(_)));

    let wrong_said = synthetic_said(b"wrong-binding-dossier-said")?;
    let wrong_binding =
        build_signed_derivative_exn(&presenter, "/dossier/token-binding", &wrong_said)?;
    assert!(matches!(
        verifier.verify_dossier(
            &DossierPresentation {
                freshness_rules: &[],
                derivative: Some(DossierDerivative::TokenBinding {
                    signed_binding_exn: &wrong_binding,
                    presenter_kel: &presenter_verified_kel,
                }),
                ..*base_pres
            },
            horizon,
        ),
        Err(DossierVerifyError::DerivativeMismatch)
    ));

    let imposter_binding =
        build_signed_derivative_exn(&imposter, "/dossier/token-binding", root_dossier_said)?;
    assert!(matches!(
        verifier.verify_dossier(
            &DossierPresentation {
                freshness_rules: &[],
                derivative: Some(DossierDerivative::TokenBinding {
                    signed_binding_exn: &imposter_binding,
                    presenter_kel: &presenter_verified_kel,
                }),
                ..*base_pres
            },
            horizon,
        ),
        Err(DossierVerifyError::DerivativeMismatch | DossierVerifyError::Kel(_))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn dossier_evidentum_freshness_rules_and_authenticated_derivatives() -> TestOutcome {
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut ev_issuer = ControlledLedger::incept_unwitnessed()?;
    let verifier = Verifier::new(VerificationPolicy::standard());

    let dossier_schema_said = synthetic_said(b"s4a-fresh-deriv-dossier")?;
    let ev_schema_said = synthetic_said(b"s4a-fresh-deriv-ev")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let ev_schema = SaidPinnedSchema::from_said(ev_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 2] = [&dossier_schema, &ev_schema];

    let ev = AcdcBuilder::with_schema_said(ev_issuer.aid.clone(), ev_schema_said.clone())
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","metric":"fresh"}}"#))?
        .build()?;
    ev_issuer.append_interaction(
        vec![Seal::Digest {
            d: ev.said().clone(),
        }],
        None,
    )?;

    let edge = EdgeRule::new("fresh_ev", ev.said().clone())
        .with_schema(ev_schema_said)
        .with_operator(EdgeOperator::Ni2I);
    let root_dossier = AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said)
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}"}}"#))?
        .edges(None, std::slice::from_ref(&edge))?
        .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: root_dossier.said().clone(),
        }],
        None,
    )?;

    let curator_kel = curator.stream_bytes();
    let issuer_kel = ev_issuer.stream_bytes();
    let kel_refs: [&[u8]; 2] = [&curator_kel, &issuer_kel];
    let eval_oct_2 = DossierHorizon::CurrentHead {
        eval_time: UtcTimestamp::parse(T_2026_10_02)?,
    };
    let fresh_ok_rule = [EvidentumFreshnessRule {
        edge_label: "fresh_ev",
        max_age_s: 86_400,
    }];
    let stale_rule = [EvidentumFreshnessRule {
        edge_label: "fresh_ev",
        max_age_s: 86_399,
    }];

    let base_pres = DossierPresentation {
        root_dossier_json: root_dossier.as_bytes(),
        evidentia_acdc_jsons: &[ev.as_bytes()],
        kel_streams: &kel_refs,
        tel_frames: &[],
        blindable_openings: &[],
        schemas: &schemas,
        custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
        freshness_rules: &fresh_ok_rule,
        derivative: None,
    };
    assert!(matches!(
        verifier.verify_dossier(&base_pres, eval_oct_2)?,
        DossierOutcome::Valid(_)
    ));
    assert!(matches!(
        verifier.verify_dossier(
            &DossierPresentation {
                freshness_rules: &stale_rule,
                ..base_pres
            },
            eval_oct_2,
        ),
        Err(DossierVerifyError::TemporalViolation)
    ));

    assert_citation_derivative_cases(&verifier, &base_pres, root_dossier.said(), eval_oct_2)?;
    assert_token_binding_derivative_cases(&verifier, &base_pres, root_dossier.said(), eval_oct_2)?;
    Ok(())
}

// ===========================================================================
// 5. `Verifier::verify_did_webs_bundle` (`M4` Deactivation, `M5` `#<key_qb64>`)
// ===========================================================================

fn assert_port_encoded_did_webs_uris(aid_str: &str) -> TestOutcome {
    for pct in ["%3A", "%3a"] {
        let with_port_raw = format!("did:webs:example.com{pct}8443:orgs:acme:{aid_str}");
        let parsed = DidWebsUri::parse(&with_port_raw)?;
        assert_eq!(parsed.host(), "example.com");
        assert_eq!(parsed.port(), Some(8443));
        assert_eq!(
            parsed.path_segments(),
            &[String::from("orgs"), String::from("acme")]
        );
        assert_eq!(
            parsed.did_json_https_url(),
            format!("https://example.com:8443/orgs/acme/{aid_str}/did.json")
        );
        assert_eq!(
            parsed.keri_cesr_https_url(),
            format!("https://example.com:8443/orgs/acme/{aid_str}/keri.cesr")
        );
    }
    Ok(())
}

fn assert_malformed_did_webs_uris_rejected(aid_str: &str) {
    let malformed = [
        format!("did:web:example.com:orgs:{aid_str}"),
        format!("did:webs:example.com:..:{aid_str}"),
        format!("did:webs:example.com:.:{aid_str}"),
        format!("did:webs:example.com:%2e%2e:{aid_str}"),
        format!("did:webs:example.com:%2E:{aid_str}"),
        format!("did:webs:example.com:a%2fb:{aid_str}"),
        format!("did:webs:example.com:a\\b:{aid_str}"),
        format!("did:webs:example.com::orgs:{aid_str}"),
        format!("did:webs:example.com%3A99999:orgs:{aid_str}"),
        String::from("did:webs:example.com:orgs:NOT_A_KERI_AID"),
    ];
    for bad in malformed {
        assert!(
            matches!(
                DidWebsUri::parse(&bad),
                Err(DidWebsVerifyError::InvalidDidUri)
            ),
            "URI {bad} should fail with InvalidDidUri"
        );
    }
}

#[test]
fn did_webs_uri_parse_policies_ports_and_traversal_rejections() -> TestOutcome {
    let aid = synthetic_identifier(0xa1)?;
    let aid_str = identifier_qb64(&aid);

    let standard_raw = format!("did:webs:auth.selo.id:did-webs:{aid_str}");
    let standard = DidWebsUri::parse(&standard_raw)?;
    assert_eq!(standard.as_str(), standard_raw);
    assert_eq!(standard.host(), "auth.selo.id");
    assert_eq!(standard.port(), None);
    assert_eq!(standard.path_segments(), &[String::from("did-webs")]);
    assert_eq!(standard.aid(), &aid);
    assert_eq!(
        standard.did_json_https_url(),
        format!("https://auth.selo.id/did-webs/{aid_str}/did.json")
    );
    assert_eq!(
        standard.keri_cesr_https_url(),
        format!("https://auth.selo.id/did-webs/{aid_str}/keri.cesr")
    );

    assert_port_encoded_did_webs_uris(&aid_str)?;

    let pathless_raw = format!("did:webs:example.com:{aid_str}");
    assert!(matches!(
        DidWebsUri::parse(&pathless_raw),
        Err(DidWebsVerifyError::MissingRequiredPath)
    ));
    assert!(matches!(
        DidWebsUri::parse_with_policy(&pathless_raw, DidWebsPathPolicy::PathRequired),
        Err(DidWebsVerifyError::MissingRequiredPath)
    ));
    let origin_aid =
        DidWebsUri::parse_with_policy(&pathless_raw, DidWebsPathPolicy::AllowOriginAidPath)?;
    let empty_segments: &[String] = &[];
    assert_eq!(origin_aid.path_segments(), empty_segments);
    assert_eq!(
        origin_aid.did_json_https_url(),
        format!("https://example.com/{aid_str}/did.json")
    );
    assert_eq!(
        origin_aid.keri_cesr_https_url(),
        format!("https://example.com/{aid_str}/keri.cesr")
    );

    assert_malformed_did_webs_uris_rejected(&aid_str);
    Ok(())
}

fn assert_single_sig_public_did_webs_bundle(verifier: &Verifier) -> TestOutcome {
    let mut single = ControlledLedger::incept_unwitnessed()?;
    let single_aid_str = identifier_qb64(&single.aid);
    let single_did =
        DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{single_aid_str}"))?;
    let single_reg = single.issue_v1_registry(0xa2, None)?;
    let public_alias = AcdcBuilder::with_schema_said(
        single.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(single_reg.registry_said.clone())
    .untargeted_attributes(&format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{}"]}}"#,
        single_did.as_str()
    ))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let single_iss = single.anchor_v1_issuance(
        &single_reg.registry_said,
        public_alias.said(),
        T_2026_10_01,
        None,
    )?;

    let single_did_json = build_single_key_did_json(&single_did, &single.current.verifying)?;
    let mut single_frames: Vec<&[u8]> = single.frames.iter().map(Vec::as_slice).collect();
    single_frames.push(&single_reg.vcp_frame);
    single_frames.push(&single_iss.iss_frame);
    single_frames.push(public_alias.as_bytes());

    let verified_single =
        verifier.verify_did_webs_bundle(&single_did, &single_did_json, &single_frames, None)?;
    assert_eq!(verified_single.did, single_did);
    assert_eq!(verified_single.aid, single.aid);
    assert_eq!(verified_single.lifecycle, DidLifecycleStatus::Active);
    assert_eq!(verified_single.version_sn, 2);
    assert_eq!(
        verified_single.authorized_aliases,
        vec![single_did.as_str().to_owned()]
    );
    Ok(())
}

fn assert_multisig_private_did_webs_bundle(verifier: &Verifier) -> TestOutcome {
    let k0 = generate_key()?;
    let k1 = generate_key()?;
    let k2 = generate_key()?;
    let n0 = generate_key()?;
    let n1 = generate_key()?;
    let n2 = generate_key()?;
    let multisig_genesis = InceptionBuilder::new()
        .keys(vec![
            k0.verifying.clone(),
            k1.verifying.clone(),
            k2.verifying.clone(),
        ])
        .threshold(SigningThreshold::Simple(2))
        .next_keys(vec![n0.next_digest, n1.next_digest, n2.next_digest])
        .next_threshold(SigningThreshold::Simple(2))
        .build()?;
    let multisig_aid = multisig_genesis
        .identifier()
        .ok_or("missing multisig identifier")?;
    let multisig_aid_str = identifier_qb64(&multisig_aid);
    let multisig_uri = DidWebsUri::parse(&format!(
        "did:webs:example.com%3A8443:orgs:acme:{multisig_aid_str}"
    ))?;

    let multisig_registry_event =
        RegistryInceptionBuilder::new(multisig_aid.clone(), salt_nonce(0xa3)?)
            .config(vec![ConfigTrait::NoBackers])
            .build()?;
    let multisig_reg = multisig_registry_event.said().clone();
    let private_alias = AcdcBuilder::with_schema_said(
        multisig_aid.clone(),
        parse_said(DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID)?,
    )
    .nonce(salt_nonce(0xa4)?)
    .subject_nonce(salt_nonce(0xa5)?)
    .registry(multisig_reg.clone())
    .untargeted_attributes(&format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{}"]}}"#,
        multisig_uri.as_str()
    ))?
    .rules_json(DESIGNATED_ALIASES_PRIVATE_RULES_JSON)?
    .build()?;
    let multisig_iss = IssueBuilder::new(
        private_alias.said().clone(),
        multisig_reg.clone(),
        T_2026_10_01,
    )
    .build()?;

    let ixn_one = InteractionBuilder::new()
        .prefix(multisig_aid.clone())
        .prior_event_said(multisig_genesis.said().clone())
        .sn(1)
        .anchors(vec![registry_event_seal(
            &multisig_reg,
            0,
            multisig_registry_event.said(),
        )])
        .build()?;
    let ixn_two = InteractionBuilder::new()
        .prefix(multisig_aid.clone())
        .prior_event_said(ixn_one.said().clone())
        .sn(2)
        .anchors(vec![registry_event_seal(
            private_alias.said(),
            0,
            multisig_iss.said(),
        )])
        .build()?;

    let co_signers = [(0_u32, &k0.pair), (2_u32, &k2.pair)];
    let f0 = sign_kel_frame(&multisig_genesis, &co_signers, &[])?;
    let f1 = sign_kel_frame(&ixn_one, &co_signers, &[])?;
    let f2 = sign_kel_frame(&ixn_two, &co_signers, &[])?;
    let vcp_f = v1_tel_source_frame(&multisig_registry_event, 1, ixn_one.said())?;
    let iss_f = v1_tel_source_frame(&multisig_iss, 2, ixn_two.said())?;

    let resolver_envelope = build_multisig_resolver_envelope(
        multisig_uri.as_str(),
        &multisig_aid_str,
        [&k0.verifying, &k1.verifying, &k2.verifying],
    )?;

    let frames: [&[u8]; 6] = [&f0, &f1, &f2, &vcp_f, &iss_f, private_alias.as_bytes()];
    let bundle_verdict =
        verifier.verify_did_webs_bundle(&multisig_uri, &resolver_envelope, &frames, None)?;
    assert_eq!(bundle_verdict.aid, multisig_aid);
    assert_eq!(bundle_verdict.lifecycle, DidLifecycleStatus::Active);
    assert_eq!(bundle_verdict.version_sn, 2);
    Ok(())
}

fn build_multisig_resolver_envelope(
    did_str: &str,
    multisig_aid_str: &str,
    keys: [&VerifyingKey<'static>; 3],
) -> Result<Vec<u8>, TestError> {
    let vm0 = jwk_verification_method(did_str, &format!("#{}", keys[0].to_qb64()), keys[0])?;
    let vm1 = jwk_verification_method(did_str, &format!("#{}", keys[1].to_qb64()), keys[1])?;
    let vm2 = jwk_verification_method(did_str, &format!("#{}", keys[2].to_qb64()), keys[2])?;
    Ok(serde_json::to_vec(&json!({
        "didDocument": {
            "id": did_str,
            "verificationMethod": [vm0, vm1, vm2, {
                "id": format!("#{multisig_aid_str}"),
                "type": "ConditionalProof2022",
                "controller": did_str,
                "threshold": 2,
                "conditionThreshold": [
                    format!("#{}", keys[0].to_qb64()),
                    format!("#{}", keys[1].to_qb64()),
                    format!("#{}", keys[2].to_qb64()),
                ],
            }],
            "alsoKnownAs": [did_str],
        },
        "didDocumentMetadata": {
            "versionId": "2",
            "equivalentId": [did_str],
        },
        "didResolutionMetadata": {
            "contentType": "application/did+ld+json",
        },
    }))?)
}

#[test]
#[cfg_attr(miri, ignore)]
fn did_webs_bundle_single_sig_multisig_public_private_aliases_and_resolver_envelope() -> TestOutcome
{
    let verifier = Verifier::new(VerificationPolicy::standard());
    assert_single_sig_public_did_webs_bundle(&verifier)?;
    assert_multisig_private_did_webs_bundle(&verifier)?;
    Ok(())
}

fn assert_did_document_tampering_rejections(
    verifier: &Verifier,
    did_uri: &DidWebsUri,
    subject_key: &VerifyingKey<'_>,
    other_key: &VerifyingKey<'_>,
    active_refs: &[&[u8]],
) -> TestOutcome {
    let did_str = did_uri.as_str();

    // `M5`: Wrong `verificationMethod` `id` (non-`#<key_qb64>`) -> `DocumentStateMismatch`
    let wrong_vm_id = jwk_verification_method(
        did_str,
        &format!("{did_str}#{}", subject_key.to_qb64()),
        subject_key,
    )?;
    let wrong_id_doc = serde_json::to_vec(&json!({
        "id": did_str,
        "verificationMethod": [wrong_vm_id],
    }))?;
    assert!(matches!(
        verifier.verify_did_webs_bundle(did_uri, &wrong_id_doc, active_refs, None),
        Err(DidWebsVerifyError::DocumentStateMismatch)
    ));

    // Wrong `controller != didDocument.id` -> `DocumentStateMismatch`
    let wrong_ctrl_vm = jwk_verification_method(
        "did:webs:evil.example:orgs:EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        &format!("#{}", subject_key.to_qb64()),
        subject_key,
    )?;
    let wrong_ctrl_doc = serde_json::to_vec(&json!({
        "id": did_str,
        "verificationMethod": [wrong_ctrl_vm],
    }))?;
    assert!(matches!(
        verifier.verify_did_webs_bundle(did_uri, &wrong_ctrl_doc, active_refs, None),
        Err(DidWebsVerifyError::DocumentStateMismatch)
    ));

    // Tampered JWK key material -> `DocumentStateMismatch`
    let tampered_jwk_vm =
        jwk_verification_method(did_str, &format!("#{}", subject_key.to_qb64()), other_key)?;
    let tampered_jwk_doc = serde_json::to_vec(&json!({
        "id": did_str,
        "verificationMethod": [tampered_jwk_vm],
    }))?;
    assert!(matches!(
        verifier.verify_did_webs_bundle(did_uri, &tampered_jwk_doc, active_refs, None),
        Err(DidWebsVerifyError::DocumentStateMismatch)
    ));

    // Case 6 (Security Upgrade B): `alsoKnownAs` injecting an unauthorized alias not listed in
    // `keri.cesr`'s `DesignatedAliases` ACDC -> `DocumentStateMismatch`!
    let valid_vm =
        jwk_verification_method(did_str, &format!("#{}", subject_key.to_qb64()), subject_key)?;
    let unauthorized_aka_doc = serde_json::to_vec(&json!({
        "id": did_str,
        "verificationMethod": [valid_vm],
        "alsoKnownAs": [did_str, "did:web:unauthorized.example"],
    }))?;
    assert!(matches!(
        verifier.verify_did_webs_bundle(did_uri, &unauthorized_aka_doc, active_refs, None),
        Err(DidWebsVerifyError::DocumentStateMismatch)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn did_webs_bundle_rejects_revoked_alias_wrong_vm_id_wrong_controller_and_tampered_jwk()
-> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let other_subject = ControlledLedger::incept_unwitnessed()?;
    let other_key = generate_key()?;
    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_str = did_uri.as_str();

    let reg = subject.issue_v1_registry(0xb1, None)?;
    let alias = AcdcBuilder::with_schema_said(
        subject.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(reg.registry_said.clone())
    .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","ids":["{did_str}"]}}"#))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let iss = subject.anchor_v1_issuance(&reg.registry_said, alias.said(), T_2026_10_01, None)?;
    let valid_did_json = build_single_key_did_json(&did_uri, &subject.current.verifying)?;

    let active_kel_frames = subject.frames.clone();
    let mut active_refs: Vec<&[u8]> = active_kel_frames.iter().map(Vec::as_slice).collect();
    active_refs.push(&reg.vcp_frame);
    active_refs.push(&iss.iss_frame);
    active_refs.push(alias.as_bytes());
    assert!(
        verifier
            .verify_did_webs_bundle(&did_uri, &valid_did_json, &active_refs, None)
            .is_ok()
    );

    let wrong_aid_did = DidWebsUri::parse(&format!(
        "did:webs:auth.selo.id:did-webs:{}",
        identifier_qb64(&other_subject.aid)
    ))?;
    assert!(matches!(
        verifier.verify_did_webs_bundle(&wrong_aid_did, &valid_did_json, &active_refs, None),
        Err(DidWebsVerifyError::AidMismatch)
    ));

    let without_alias: Vec<&[u8]> = active_refs[..active_refs.len() - 1].to_vec();
    assert!(matches!(
        verifier.verify_did_webs_bundle(&did_uri, &valid_did_json, &without_alias, None),
        Err(DidWebsVerifyError::MissingOrRevokedDesignatedAliases)
    ));

    assert_did_document_tampering_rejections(
        &verifier,
        &did_uri,
        &subject.current.verifying,
        &other_key.verifying,
        &active_refs,
    )?;

    let rev_f = subject.anchor_v1_revocation(
        &reg.registry_said,
        alias.said(),
        iss.iss_event.said(),
        T_2026_10_02,
        None,
    )?;
    let mut revoked_refs: Vec<&[u8]> = subject.frames.iter().map(Vec::as_slice).collect();
    revoked_refs.push(&reg.vcp_frame);
    revoked_refs.push(&iss.iss_frame);
    revoked_refs.push(&rev_f);
    revoked_refs.push(alias.as_bytes());
    assert!(matches!(
        verifier.verify_did_webs_bundle(&did_uri, &valid_did_json, &revoked_refs, None),
        Err(DidWebsVerifyError::MissingOrRevokedDesignatedAliases)
    ));
    Ok(())
}

fn assert_m4_non_rotatable_sn0_stays_active(verifier: &Verifier) -> TestOutcome {
    let ephemeral_key = generate_key()?;
    let basic_aid = Identifier::Basic(BasicPrefix::from_matter(
        ephemeral_key.verifying.as_matter().clone(),
    ));
    let basic_aid_str = identifier_qb64(&basic_aid);
    let active_sn0_did =
        DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{basic_aid_str}"))?;

    let rip =
        BlindableRegistryInceptionBuilder::new(basic_aid.clone(), salt_nonce(0xc1)?, T_2026_10_01)
            .build()?;
    let rip_reg = rip.said().clone();
    let sn0_alias = AcdcBuilder::with_schema_said(
        basic_aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(rip_reg.clone())
    .untargeted_attributes(&format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{}"]}}"#,
        active_sn0_did.as_str()
    ))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let upd_issued =
        BoundStateUpdateBuilder::new(rip_reg.clone(), 1, rip_reg.clone(), T_2026_10_01)
            .acdc(sn0_alias.said().clone())
            .state(TransactionState::new(Cow::Borrowed("issued"))?)
            .build()?;

    let placeholder_said = Said::from_matter(digest(DigestCode::Blake3_256, b"placeholder")?);
    let sn0_icp = InceptionEvent::new(InceptionFields {
        prefix: basic_aid,
        sn: Number::new(0),
        said: placeholder_said,
        keys: vec![ephemeral_key.verifying.clone()],
        threshold: SigningThreshold::Simple(1),
        next_keys: vec![],
        next_threshold: SigningThreshold::Simple(0),
        witnesses: vec![],
        witness_threshold: Toad::exact(0, 0)?,
        config: vec![],
        anchors: vec![
            registry_event_seal(&rip_reg, 0, rip.said()),
            registry_event_seal(&rip_reg, 1, upd_issued.said()),
        ],
        threshold_form: ThresholdForm::HexString,
    })?
    .serialize()?;
    let sn0_icp_frame = sign_kel_frame(&sn0_icp, &[(0, &ephemeral_key.pair)], &[])?;

    let rip_sig = ephemeral_key
        .pair
        .sign_indexed(rip.as_bytes(), 0, IndexMode::Both)?;
    let rip_sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&rip_sig))?;
    let upd_sig = ephemeral_key
        .pair
        .sign_indexed(upd_issued.as_bytes(), 0, IndexMode::Both)?;
    let upd_sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&upd_sig))?;
    let src_sn0 = TelSource::new(Number::new(0), sn0_icp.said().clone());
    let rip_f = rip.frame_v2(Some(&src_sn0), Some(&rip_sigs), None, None, None)?;
    let upd_f = upd_issued.frame_v2(Some(&src_sn0), Some(&upd_sigs), None, None, None)?;

    let sn0_did_json = build_single_key_did_json(&active_sn0_did, &ephemeral_key.verifying)?;
    let sn0_frames: [&[u8]; 4] = [&sn0_icp_frame, &rip_f, &upd_f, sn0_alias.as_bytes()];
    let verified_sn0 =
        verifier.verify_did_webs_bundle(&active_sn0_did, &sn0_did_json, &sn0_frames, None)?;
    assert_eq!(verified_sn0.lifecycle, DidLifecycleStatus::Active);
    assert_eq!(verified_sn0.version_sn, 0);
    Ok(())
}

fn assert_m4_empty_next_rotation_deactivates(verifier: &Verifier) -> TestOutcome {
    let k_gen = generate_key()?;
    let k_rot = generate_key()?;
    let rot_icp = InceptionBuilder::new()
        .keys(vec![k_gen.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![k_rot.next_digest])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let retired_aid = rot_icp.identifier().ok_or("missing retired aid")?;
    let retired_aid_str = identifier_qb64(&retired_aid);
    let retired_uri =
        DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{retired_aid_str}"))?;

    let deact_rip = BlindableRegistryInceptionBuilder::new(
        retired_aid.clone(),
        salt_nonce(0xc2)?,
        T_2026_10_01,
    )
    .build()?;
    let deact_reg = deact_rip.said().clone();
    let deact_alias = AcdcBuilder::with_schema_said(
        retired_aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(deact_reg.clone())
    .untargeted_attributes(&format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{}"]}}"#,
        retired_uri.as_str()
    ))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let deact_upd =
        BoundStateUpdateBuilder::new(deact_reg.clone(), 1, deact_reg.clone(), T_2026_10_01)
            .acdc(deact_alias.said().clone())
            .state(TransactionState::new(Cow::Borrowed("issued"))?)
            .build()?;

    let rot_sn1 = RotationBuilder::new()
        .prefix(retired_aid)
        .prior_event_said(rot_icp.said().clone())
        .keys(vec![k_rot.verifying.clone()])
        .prior_witnesses(vec![])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .next_threshold(SigningThreshold::Simple(0))
        .anchors(vec![
            registry_event_seal(&deact_reg, 0, deact_rip.said()),
            registry_event_seal(&deact_reg, 1, deact_upd.said()),
        ])
        .build()?;
    let f_icp = sign_kel_frame(&rot_icp, &[(0, &k_gen.pair)], &[])?;
    let f_rot = sign_kel_frame(&rot_sn1, &[(0, &k_rot.pair)], &[])?;

    let d_rip_sig = k_rot
        .pair
        .sign_indexed(deact_rip.as_bytes(), 0, IndexMode::Both)?;
    let d_rip_sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&d_rip_sig))?;
    let d_upd_sig = k_rot
        .pair
        .sign_indexed(deact_upd.as_bytes(), 0, IndexMode::Both)?;
    let d_upd_sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&d_upd_sig))?;
    let src_sn1 = TelSource::new(Number::new(1), rot_sn1.said().clone());
    let d_rip_f = deact_rip.frame_v2(Some(&src_sn1), Some(&d_rip_sigs), None, None, None)?;
    let d_upd_f = deact_upd.frame_v2(Some(&src_sn1), Some(&d_upd_sigs), None, None, None)?;

    let deact_frames: [&[u8]; 5] = [&f_icp, &f_rot, &d_rip_f, &d_upd_f, deact_alias.as_bytes()];
    assert_deactivated_bundle_documents(verifier, &retired_uri, &k_rot.verifying, &deact_frames)
}

fn assert_deactivated_bundle_documents(
    verifier: &Verifier,
    retired_uri: &DidWebsUri,
    rotated_key: &VerifyingKey<'static>,
    deact_frames: &[&[u8]],
) -> TestOutcome {
    let empty_vm_doc = serde_json::to_vec(&json!({
        "id": retired_uri.as_str(),
        "verificationMethod": [],
        "alsoKnownAs": [retired_uri.as_str()],
    }))?;
    let verified_empty_vm =
        verifier.verify_did_webs_bundle(retired_uri, &empty_vm_doc, deact_frames, None)?;
    assert_eq!(verified_empty_vm.lifecycle, DidLifecycleStatus::Deactivated);
    assert_eq!(verified_empty_vm.version_sn, 1);

    let null_rotated_key_doc = build_single_key_did_json(retired_uri, rotated_key)?;
    let verified_null_rot_vm =
        verifier.verify_did_webs_bundle(retired_uri, &null_rotated_key_doc, deact_frames, None)?;
    assert_eq!(
        verified_null_rot_vm.lifecycle,
        DidLifecycleStatus::Deactivated
    );
    assert_eq!(verified_null_rot_vm.version_sn, 1);

    let lying_metadata_envelope = serde_json::to_vec(&json!({
        "didDocument": {
            "id": retired_uri.as_str(),
            "verificationMethod": [],
        },
        "didDocumentMetadata": {
            "deactivated": false,
        },
        "didResolutionMetadata": {},
    }))?;
    assert!(matches!(
        verifier.verify_did_webs_bundle(retired_uri, &lying_metadata_envelope, deact_frames, None,),
        Err(DidWebsVerifyError::DocumentStateMismatch)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn m4_did_webs_non_rotatable_inception_stays_active_while_empty_next_rotation_deactivates()
-> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    assert_m4_non_rotatable_sn0_stays_active(&verifier)?;
    assert_m4_empty_next_rotation_deactivates(&verifier)?;
    Ok(())
}

// ===========================================================================
// 6. Post-R3 Council Round 2 Red-Team Tightenings & Guards
// ===========================================================================

fn unix_seconds_of(rfc3339: &str) -> Result<u64, TestError> {
    let nanos = UtcTimestamp::parse(rfc3339)?.unix_nanos();
    Ok(u64::try_from(nanos.div_euclid(1_000_000_000))?)
}

fn noncer_from_said(said: &Said<'_>) -> Result<Noncer<'static>, TestError> {
    Ok(MatterBuilder::new()
        .from_qualified_base64(said.to_qb64b())?
        .narrow::<NoncerCode>()?
        .into_static())
}

fn build_idp_bridge_attestation_acdc(
    issuer: &Identifier<'static>,
    registry: &Said<'static>,
    subject: &Identifier<'static>,
    verified_at: &str,
    expires_at: &str,
) -> Result<SerializedAcdc, TestError> {
    let salted_hash = synthetic_said(b"s4a-idp-salted-subject-hash")?.to_qb64();
    let extra = format!(
        r#"{{"dt":"{T_2026_10_01}","issuer_origin":"https://accounts.google.com","salted_subject_hash_b3":"{salted_hash}","verified_at":"{verified_at}","expires_at":"{expires_at}"}}"#
    );
    Ok(AcdcBuilder::with_schema_said(
        issuer.clone(),
        parse_said(SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID)?,
    )
    .registry(registry.clone())
    .targeted_attributes(subject.clone(), Some(&extra))?
    .build()?)
}

fn build_oauth_client_acdc(
    issuer: &Identifier<'static>,
    registry: &Said<'static>,
    subject: &Identifier<'static>,
) -> Result<SerializedAcdc, TestError> {
    let extra = format!(
        r#"{{"dt":"{T_2026_10_01}","client_id":"selo-cli","redirect_uris":["http://127.0.0.1:8400/cb"],"token_binding":"DpopRequired","grant_types":["authorization_code"]}}"#
    );
    Ok(
        AcdcBuilder::with_schema_said(issuer.clone(), parse_said(SELO_OAUTH_CLIENT_SCHEMA_SAID)?)
            .registry(registry.clone())
            .targeted_attributes(subject.clone(), Some(&extra))?
            .build()?,
    )
}

fn default_escalation_caveats() -> Result<CaveatSet, TestError> {
    Ok(CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        CeilingSet::try_from_ceilings([NumericCeiling::from_name("usd", 50)?])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0b0001),
            not_before_unix_s: 1_000,
            expires_at_unix_s: 2_000_000_000,
            remaining_delegation_depth: 1,
        },
    ))
}

struct NonAuthorityEscalationCorpus {
    idp_parent: SerializedAcdc,
    oauth_parent: SerializedAcdc,
    custom_parent: SerializedAcdc,
    root_evidence: SerializedAcdc,
    grant_from_idp: SerializedAcdc,
    grant_from_oauth: SerializedAcdc,
    grant_from_custom: SerializedAcdc,
    custom_from_idp: SerializedAcdc,
    custom_from_oauth: SerializedAcdc,
    grant_with_ni2i: SerializedAcdc,
    tel_frames: Vec<Vec<u8>>,
}

struct NonAuthorityParents {
    idp_parent: SerializedAcdc,
    oauth_parent: SerializedAcdc,
    custom_parent: SerializedAcdc,
    root_evidence: SerializedAcdc,
    grant_with_ni2i: SerializedAcdc,
}

fn mint_non_authority_root_credentials(
    root: &mut ControlledLedger,
    mallory_aid: &Identifier<'static>,
    holder_aid: &Identifier<'static>,
    custom_schema_said: &Said<'static>,
    tel_frames: &mut Vec<Vec<u8>>,
) -> Result<NonAuthorityParents, TestError> {
    let root_reg = root.issue_v1_registry(0xd1, None)?;
    tel_frames.push(root_reg.vcp_frame);

    let idp_parent = build_idp_bridge_attestation_acdc(
        &root.aid,
        &root_reg.registry_said,
        mallory_aid,
        T_2026_10_01,
        T_2026_10_10,
    )?;
    let oauth_parent = build_oauth_client_acdc(&root.aid, &root_reg.registry_said, mallory_aid)?;
    let dt_extra = format!(r#"{{"dt":"{T_2026_10_01}"}}"#);
    let custom_parent = AcdcBuilder::with_schema_said(root.aid.clone(), custom_schema_said.clone())
        .registry(root_reg.registry_said.clone())
        .targeted_attributes(mallory_aid.clone(), Some(&dt_extra))?
        .build()?;
    let root_evidence = AcdcBuilder::with_schema_said(root.aid.clone(), custom_schema_said.clone())
        .registry(root_reg.registry_said.clone())
        .targeted_attributes(holder_aid.clone(), Some(&dt_extra))?
        .build()?;
    let ni2i_edge = EdgeRule::new("context", root_evidence.said().clone())
        .with_schema(custom_schema_said.clone())
        .with_operator(EdgeOperator::Ni2I);
    let grant_with_ni2i = build_capability_grant_acdc(
        &root.aid,
        &root_reg.registry_said,
        holder_aid,
        &default_escalation_caveats()?,
        Some(std::slice::from_ref(&ni2i_edge)),
    )?;
    for cred in [
        &idp_parent,
        &oauth_parent,
        &custom_parent,
        &root_evidence,
        &grant_with_ni2i,
    ] {
        tel_frames.push(
            root.anchor_v1_issuance(&root_reg.registry_said, cred.said(), T_2026_10_01, None)?
                .iss_frame,
        );
    }
    Ok(NonAuthorityParents {
        idp_parent,
        oauth_parent,
        custom_parent,
        root_evidence,
        grant_with_ni2i,
    })
}

fn build_custom_escalation_child(
    issuer: &Identifier<'static>,
    registry: &Said<'static>,
    holder: &Identifier<'static>,
    custom_schema_said: &Said<'static>,
    edge: &EdgeRule<'_>,
) -> Result<SerializedAcdc, TestError> {
    let dt_extra = format!(r#"{{"dt":"{T_2026_10_01}"}}"#);
    Ok(
        AcdcBuilder::with_schema_said(issuer.clone(), custom_schema_said.clone())
            .registry(registry.clone())
            .targeted_attributes(holder.clone(), Some(&dt_extra))?
            .edges(None, std::slice::from_ref(edge))?
            .build()?,
    )
}

fn mint_non_authority_escalation_corpus(
    root: &mut ControlledLedger,
    mallory: &mut ControlledLedger,
    holder_aid: &Identifier<'static>,
    custom_schema_said: &Said<'static>,
) -> Result<NonAuthorityEscalationCorpus, TestError> {
    let mut tel_frames = Vec::new();
    let parents = mint_non_authority_root_credentials(
        root,
        &mallory.aid,
        holder_aid,
        custom_schema_said,
        &mut tel_frames,
    )?;
    let mallory_reg = mallory.issue_v1_registry(0xd2, None)?;
    tel_frames.push(mallory_reg.vcp_frame);

    let idp_edge = EdgeRule::new("authority", parents.idp_parent.said().clone())
        .with_schema(parse_said(SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID)?)
        .with_operator(EdgeOperator::I2I);
    let oauth_edge = EdgeRule::new("authority", parents.oauth_parent.said().clone())
        .with_schema(parse_said(SELO_OAUTH_CLIENT_SCHEMA_SAID)?)
        .with_operator(EdgeOperator::I2I);
    let custom_edge = EdgeRule::new("authority", parents.custom_parent.said().clone())
        .with_schema(custom_schema_said.clone())
        .with_operator(EdgeOperator::I2I);
    let caveats = default_escalation_caveats()?;

    let grant_from_idp = build_capability_grant_acdc(
        &mallory.aid,
        &mallory_reg.registry_said,
        holder_aid,
        &caveats,
        Some(std::slice::from_ref(&idp_edge)),
    )?;
    let grant_from_oauth = build_capability_grant_acdc(
        &mallory.aid,
        &mallory_reg.registry_said,
        holder_aid,
        &caveats,
        Some(std::slice::from_ref(&oauth_edge)),
    )?;
    let grant_from_custom = build_capability_grant_acdc(
        &mallory.aid,
        &mallory_reg.registry_said,
        holder_aid,
        &caveats,
        Some(std::slice::from_ref(&custom_edge)),
    )?;
    let custom_from_idp = build_custom_escalation_child(
        &mallory.aid,
        &mallory_reg.registry_said,
        holder_aid,
        custom_schema_said,
        &idp_edge,
    )?;
    let custom_from_oauth = build_custom_escalation_child(
        &mallory.aid,
        &mallory_reg.registry_said,
        holder_aid,
        custom_schema_said,
        &oauth_edge,
    )?;
    for forged in [
        &grant_from_idp,
        &grant_from_oauth,
        &grant_from_custom,
        &custom_from_idp,
        &custom_from_oauth,
    ] {
        tel_frames.push(
            mallory
                .anchor_v1_issuance(
                    &mallory_reg.registry_said,
                    forged.said(),
                    T_2026_10_01,
                    None,
                )?
                .iss_frame,
        );
    }

    Ok(NonAuthorityEscalationCorpus {
        idp_parent: parents.idp_parent,
        oauth_parent: parents.oauth_parent,
        custom_parent: parents.custom_parent,
        root_evidence: parents.root_evidence,
        grant_from_idp,
        grant_from_oauth,
        grant_from_custom,
        custom_from_idp,
        custom_from_oauth,
        grant_with_ni2i: parents.grant_with_ni2i,
        tel_frames,
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn claude_h1_non_authority_parent_escalation_and_capability_grant_ni2i_rejected() -> TestOutcome {
    let mut root = ControlledLedger::incept_unwitnessed()?;
    let mut mallory = ControlledLedger::incept_unwitnessed()?;
    let holder = ControlledLedger::incept_unwitnessed()?;
    let trusted_roots = TrustedRootSet::from_identifiers([root.aid.clone()]);
    let verifier = Verifier::new(VerificationPolicy::standard());

    let custom_schema_said = synthetic_said(b"s4a-claude-h1-custom-leaf")?;
    let custom_schema = SaidPinnedSchema::from_said(custom_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 1] = [&custom_schema];
    let corpus = mint_non_authority_escalation_corpus(
        &mut root,
        &mut mallory,
        &holder.aid,
        &custom_schema_said,
    )?;

    let kels = [
        root.stream_bytes(),
        mallory.stream_bytes(),
        holder.stream_bytes(),
    ];
    let kel_refs: Vec<&[u8]> = kels.iter().map(Vec::as_slice).collect();
    let tel_refs: Vec<&[u8]> = corpus.tel_frames.iter().map(Vec::as_slice).collect();
    let chains = [
        corpus.idp_parent.as_bytes(),
        corpus.oauth_parent.as_bytes(),
        corpus.custom_parent.as_bytes(),
        corpus.root_evidence.as_bytes(),
    ];

    for (label, leaf_bytes) in [
        ("idp->capability_grant", corpus.grant_from_idp.as_bytes()),
        (
            "oauth->capability_grant",
            corpus.grant_from_oauth.as_bytes(),
        ),
        (
            "custom_parent->capability_grant",
            corpus.grant_from_custom.as_bytes(),
        ),
        ("idp->custom_leaf", corpus.custom_from_idp.as_bytes()),
        ("oauth->custom_leaf", corpus.custom_from_oauth.as_bytes()),
        (
            "capability_grant+ni2i_edge",
            corpus.grant_with_ni2i.as_bytes(),
        ),
    ] {
        let presentation = AuthorizationPresentation {
            leaf_acdc_json: leaf_bytes,
            chain_acdc_jsons: &chains,
            kel_streams: &kel_refs,
            tel_frames: &tel_refs,
            blindable_openings: &[],
            schemas: &schemas,
            trusted_roots: &trusted_roots,
            custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
        };
        let outcome = verifier.verify_authorization_chain(&presentation, 1_790_000_000);
        assert!(
            matches!(outcome, Err(AcdcVerifyError::SchemaStructuralViolation)),
            "{label} must fail closed with SchemaStructuralViolation, got {outcome:?}"
        );
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn claude_l3_idp_bridge_attestation_leaf_valid_before_expiry_guard() -> TestOutcome {
    let mut root = ControlledLedger::incept_unwitnessed()?;
    let subject = ControlledLedger::incept_unwitnessed()?;
    let trusted_roots = TrustedRootSet::from_identifiers([root.aid.clone()]);
    let verifier = Verifier::new(VerificationPolicy::standard());

    let reg = root.issue_v1_registry(0xd3, None)?;
    let valid_idp = build_idp_bridge_attestation_acdc(
        &root.aid,
        &reg.registry_said,
        &subject.aid,
        T_2026_10_01,
        T_2026_10_02,
    )?;
    let iss = root.anchor_v1_issuance(&reg.registry_said, valid_idp.said(), T_2026_10_01, None)?;

    let root_kel = root.stream_bytes();
    let subject_kel = subject.stream_bytes();
    let kel_refs: [&[u8]; 2] = [&root_kel, &subject_kel];
    let tel_refs: [&[u8]; 2] = [&reg.vcp_frame, &iss.iss_frame];

    let expires_at_unix_s = unix_seconds_of(T_2026_10_02)?;
    let presentation = AuthorizationPresentation {
        leaf_acdc_json: valid_idp.as_bytes(),
        chain_acdc_jsons: &[],
        kel_streams: &kel_refs,
        tel_frames: &tel_refs,
        blindable_openings: &[],
        schemas: &[],
        trusted_roots: &trusted_roots,
        custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
    };
    let verdict = verifier.verify_authorization_chain(&presentation, expires_at_unix_s - 1)?;
    assert_eq!(verdict.leaf_holder, subject.aid);
    assert_eq!(verdict.leaf_credential_said, *valid_idp.said());
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn claude_l3_idp_bridge_attestation_inverted_window_and_expiry_rejected() -> TestOutcome {
    let mut root = ControlledLedger::incept_unwitnessed()?;
    let subject = ControlledLedger::incept_unwitnessed()?;
    let trusted_roots = TrustedRootSet::from_identifiers([root.aid.clone()]);
    let verifier = Verifier::new(VerificationPolicy::standard());

    let reg = root.issue_v1_registry(0xd4, None)?;
    let mut tel_frames = vec![reg.vcp_frame];

    let valid_idp = build_idp_bridge_attestation_acdc(
        &root.aid,
        &reg.registry_said,
        &subject.aid,
        T_2026_10_01,
        T_2026_10_02,
    )?;
    let equal_window_idp = build_idp_bridge_attestation_acdc(
        &root.aid,
        &reg.registry_said,
        &subject.aid,
        T_2026_10_02,
        T_2026_10_02,
    )?;
    let inverted_window_idp = build_idp_bridge_attestation_acdc(
        &root.aid,
        &reg.registry_said,
        &subject.aid,
        T_2026_10_05,
        T_2026_10_02,
    )?;
    for cred in [&valid_idp, &equal_window_idp, &inverted_window_idp] {
        tel_frames.push(
            root.anchor_v1_issuance(&reg.registry_said, cred.said(), T_2026_10_01, None)?
                .iss_frame,
        );
    }

    let root_kel = root.stream_bytes();
    let subject_kel = subject.stream_bytes();
    let kel_refs: [&[u8]; 2] = [&root_kel, &subject_kel];
    let tel_refs: Vec<&[u8]> = tel_frames.iter().map(Vec::as_slice).collect();
    let expires_at_unix_s = unix_seconds_of(T_2026_10_02)?;

    for bad_window in [&equal_window_idp, &inverted_window_idp] {
        let bad_pres = AuthorizationPresentation {
            leaf_acdc_json: bad_window.as_bytes(),
            chain_acdc_jsons: &[],
            kel_streams: &kel_refs,
            tel_frames: &tel_refs,
            blindable_openings: &[],
            schemas: &[],
            trusted_roots: &trusted_roots,
            custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
        };
        let outcome = verifier.verify_authorization_chain(&bad_pres, expires_at_unix_s - 1);
        assert!(
            matches!(outcome, Err(AcdcVerifyError::SchemaStructuralViolation)),
            "verified_at >= expires_at must fail with SchemaStructuralViolation, got {outcome:?}"
        );
    }

    let valid_pres = AuthorizationPresentation {
        leaf_acdc_json: valid_idp.as_bytes(),
        chain_acdc_jsons: &[],
        kel_streams: &kel_refs,
        tel_frames: &tel_refs,
        blindable_openings: &[],
        schemas: &[],
        trusted_roots: &trusted_roots,
        custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
    };
    let expired_at_boundary = verifier.verify_authorization_chain(&valid_pres, expires_at_unix_s);
    assert!(
        matches!(
            expired_at_boundary,
            Err(AcdcVerifyError::TimeWindow(CaveatDenial::Expired))
        ),
        "IdpBridgeAttestation at expires_at_unix_s must fail with TimeWindow(Expired), got {expired_at_boundary:?}"
    );
    Ok(())
}

fn sign_blindable_event_with_attachments(
    ledger: &ControlledLedger,
    event: &SerializedBlindableEvent,
    source: &TelSource<'_>,
    blinded: Option<&BlindedStateQuadruples>,
    bound: Option<&BoundStateSextuples>,
) -> Result<Vec<u8>, TestError> {
    let sig = ledger
        .current
        .pair
        .sign_indexed(event.as_bytes(), 0, IndexMode::Both)?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    Ok(event.frame_v2(Some(source), Some(&sigs), blinded, bound, None)?)
}

struct InlineBlindedQuadBundle {
    subject_aid: Identifier<'static>,
    did_uri: DidWebsUri,
    did_json: Vec<u8>,
    kel_bytes: Vec<u8>,
    rip_frame: Vec<u8>,
    bup_valid_frame: Vec<u8>,
    bup_tampered_frame: Vec<u8>,
    alias: SerializedAcdc,
}

fn build_inline_blinded_quad_bundle() -> Result<InlineBlindedQuadBundle, TestError> {
    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_json = build_single_key_did_json(&did_uri, &subject.current.verifying)?;

    let rip = BlindableRegistryInceptionBuilder::new(
        subject.aid.clone(),
        salt_nonce(0xd5)?,
        T_2026_10_01,
    )
    .build()?;
    let reg_said = rip.said().clone();
    let alias = AcdcBuilder::with_schema_said(
        subject.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID)?,
    )
    .nonce(salt_nonce(0xd6)?)
    .registry(reg_said.clone())
    .untargeted_attributes(&format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{}"]}}"#,
        did_uri.as_str()
    ))?
    .rules_json(DESIGNATED_ALIASES_PRIVATE_RULES_JSON)?
    .build()?;

    let salt_matter = Salt::from_qb64("0ABibGluZHNhbHQwMDAwMDAx")?;
    let block = BlindingSalt::new(&salt_matter).blind(
        Number::new(1),
        TransactionDisclosure {
            acdc: Some(alias.said().clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        None,
    )?;
    let blid = block.blid(DigestCode::Blake3_256)?;
    let bup =
        BlindedStateUpdateBuilder::new(reg_said.clone(), 1, reg_said.clone(), T_2026_10_01, blid)
            .build()?;
    let anchor = subject.append_interaction(
        vec![
            registry_event_seal(&reg_said, 0, rip.said()),
            registry_event_seal(&reg_said, 1, bup.said()),
        ],
        None,
    )?;

    let src = TelSource::new(Number::new(u128::from(anchor.sn)), anchor.said);
    let rip_frame = sign_blindable_event_with_attachments(&subject, &rip, &src, None, None)?;
    let valid_quad = BlindedStateQuadruple {
        blid: block.blid(DigestCode::Blake3_256)?.as_matter().clone(),
        uuid: block.uuid,
        acdc: noncer_from_said(alias.said())?,
        state: Labeler::from_text("issued")?,
    };
    let valid_quads = BlindedStateQuadruples::from_quadruples(std::slice::from_ref(&valid_quad))?;
    let bup_valid_frame =
        sign_blindable_event_with_attachments(&subject, &bup, &src, Some(&valid_quads), None)?;

    let tampered_quad = BlindedStateQuadruple {
        uuid: salt_nonce(0xee)?,
        ..valid_quad
    };
    let tampered_quads =
        BlindedStateQuadruples::from_quadruples(std::slice::from_ref(&tampered_quad))?;
    let bup_tampered_frame =
        sign_blindable_event_with_attachments(&subject, &bup, &src, Some(&tampered_quads), None)?;

    Ok(InlineBlindedQuadBundle {
        subject_aid: subject.aid.clone(),
        did_uri,
        did_json,
        kel_bytes: subject.stream_bytes(),
        rip_frame,
        bup_valid_frame,
        bup_tampered_frame,
        alias,
    })
}

fn assert_inline_blinded_quadruple_did_webs(verifier: &Verifier) -> TestOutcome {
    let bundle = build_inline_blinded_quad_bundle()?;
    let ok_frames: [&[u8]; 4] = [
        &bundle.kel_bytes,
        &bundle.rip_frame,
        &bundle.bup_valid_frame,
        bundle.alias.as_bytes(),
    ];
    let bundle_verdict =
        verifier.verify_did_webs_bundle(&bundle.did_uri, &bundle.did_json, &ok_frames, None)?;
    assert_eq!(bundle_verdict.lifecycle, DidLifecycleStatus::Active);
    assert_eq!(bundle_verdict.aid, bundle.subject_aid);
    Ok(())
}

fn assert_inline_bound_sextuple_did_webs(verifier: &Verifier) -> TestOutcome {
    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let icp_said = subject.latest_said.clone();
    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_json = build_single_key_did_json(&did_uri, &subject.current.verifying)?;

    let rip = BlindableRegistryInceptionBuilder::new(
        subject.aid.clone(),
        salt_nonce(0xd7)?,
        T_2026_10_01,
    )
    .build()?;
    let reg_said = rip.said().clone();
    let alias = AcdcBuilder::with_schema_said(
        subject.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID)?,
    )
    .nonce(salt_nonce(0xd8)?)
    .registry(reg_said.clone())
    .untargeted_attributes(&format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{}"]}}"#,
        did_uri.as_str()
    ))?
    .rules_json(DESIGNATED_ALIASES_PRIVATE_RULES_JSON)?
    .build()?;

    let salt_matter = Salt::from_qb64("0ABibGluZHNhbHQwMDAwMDAx")?;
    let bound_block = BlindingSalt::new(&salt_matter).blind(
        Number::new(1),
        TransactionDisclosure {
            acdc: Some(alias.said().clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        Some(KeyStateBinding::Event {
            sn: Number::new(0),
            said: icp_said.clone(),
        }),
    )?;
    let blid = bound_block.blid(DigestCode::Blake3_256)?;
    let bup =
        BlindedStateUpdateBuilder::new(reg_said.clone(), 1, reg_said.clone(), T_2026_10_01, blid)
            .build()?;
    let anchor = subject.append_interaction(
        vec![
            registry_event_seal(&reg_said, 0, rip.said()),
            registry_event_seal(&reg_said, 1, bup.said()),
        ],
        None,
    )?;

    let src = TelSource::new(Number::new(u128::from(anchor.sn)), anchor.said);
    let rip_f = sign_blindable_event_with_attachments(&subject, &rip, &src, None, None)?;
    let sextuple = BoundStateSextuple {
        blid: bound_block
            .blid(DigestCode::Blake3_256)?
            .as_matter()
            .clone(),
        uuid: bound_block.uuid,
        acdc: noncer_from_said(alias.said())?,
        state: Labeler::from_text("issued")?,
        bound_sn: Number::new(0),
        bound_said: noncer_from_said(&icp_said)?,
    };
    let sextuples = BoundStateSextuples::from_sextuples(std::slice::from_ref(&sextuple))?;
    let bup_f =
        sign_blindable_event_with_attachments(&subject, &bup, &src, None, Some(&sextuples))?;

    let kel_bytes = subject.stream_bytes();
    let frames: [&[u8]; 4] = [&kel_bytes, &rip_f, &bup_f, alias.as_bytes()];
    let bundle_verdict = verifier.verify_did_webs_bundle(&did_uri, &did_json, &frames, None)?;
    assert_eq!(bundle_verdict.lifecycle, DidLifecycleStatus::Active);
    assert_eq!(bundle_verdict.aid, subject.aid);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn agy_h2_did_webs_inline_blinded_quadruples_and_bound_sextuples_open_bup() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    assert_inline_blinded_quadruple_did_webs(&verifier)?;
    assert_inline_bound_sextuple_did_webs(&verifier)?;
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn agy_h2_did_webs_tampered_inline_blinded_quadruple_fails_closed() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let bundle = build_inline_blinded_quad_bundle()?;
    let bad_frames: [&[u8]; 4] = [
        &bundle.kel_bytes,
        &bundle.rip_frame,
        &bundle.bup_tampered_frame,
        bundle.alias.as_bytes(),
    ];
    let rejected =
        verifier.verify_did_webs_bundle(&bundle.did_uri, &bundle.did_json, &bad_frames, None);
    assert!(
        matches!(rejected, Err(DidWebsVerifyError::KeriStream(_))),
        "tampered inline -a quadruple on bup must fail closed with KeriStream, got {rejected:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn agy_h2_blindable_tel_wrong_seal_source_couple_coordinate_fails_closed() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_json = build_single_key_did_json(&did_uri, &subject.current.verifying)?;

    let rip = BlindableRegistryInceptionBuilder::new(
        subject.aid.clone(),
        salt_nonce(0xd9)?,
        T_2026_10_01,
    )
    .build()?;
    let reg_said = rip.said().clone();
    let alias = AcdcBuilder::with_schema_said(
        subject.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(reg_said.clone())
    .untargeted_attributes(&format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{}"]}}"#,
        did_uri.as_str()
    ))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let upd = BoundStateUpdateBuilder::new(reg_said.clone(), 1, reg_said.clone(), T_2026_10_01)
        .acdc(alias.said().clone())
        .state(TransactionState::new(Cow::Borrowed("issued"))?)
        .build()?;
    let anchor = subject.append_interaction(
        vec![
            registry_event_seal(&reg_said, 0, rip.said()),
            registry_event_seal(&reg_said, 1, upd.said()),
        ],
        None,
    )?;

    let valid_src = TelSource::new(Number::new(u128::from(anchor.sn)), anchor.said.clone());
    let rip_ok = sign_blindable_event_with_attachments(&subject, &rip, &valid_src, None, None)?;
    let kel_bytes = subject.stream_bytes();

    let wrong_sources = [
        TelSource::new(Number::new(77), anchor.said),
        TelSource::new(
            Number::new(u128::from(anchor.sn)),
            synthetic_said(b"wrong-blindable-kel-anchor-said")?,
        ),
    ];
    for wrong_src in &wrong_sources {
        let upd_bad_src =
            sign_blindable_event_with_attachments(&subject, &upd, wrong_src, None, None)?;
        let bad_upd_frames: [&[u8]; 4] = [&kel_bytes, &rip_ok, &upd_bad_src, alias.as_bytes()];
        let out_upd = verifier.verify_did_webs_bundle(&did_uri, &did_json, &bad_upd_frames, None);
        assert!(
            matches!(out_upd, Err(DidWebsVerifyError::KeriStream(_))),
            "BlindableTelMessage upd with wrong -G/-S TelSource {wrong_src:?} must fail closed, got {out_upd:?}"
        );

        let rip_bad_src =
            sign_blindable_event_with_attachments(&subject, &rip, wrong_src, None, None)?;
        let upd_ok = sign_blindable_event_with_attachments(&subject, &upd, &valid_src, None, None)?;
        let bad_rip_frames: [&[u8]; 4] = [&kel_bytes, &rip_bad_src, &upd_ok, alias.as_bytes()];
        let out_rip = verifier.verify_did_webs_bundle(&did_uri, &did_json, &bad_rip_frames, None);
        assert!(
            matches!(out_rip, Err(DidWebsVerifyError::KeriStream(_))),
            "BlindableTelMessage rip with wrong -G/-S TelSource {wrong_src:?} must fail closed, got {out_rip:?}"
        );
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn agy_m1_designated_aliases_private_without_top_level_nonce_guard() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_json = build_single_key_did_json(&did_uri, &subject.current.verifying)?;

    let reg = subject.issue_v1_registry(0xda, None)?;
    let private_no_top_u = AcdcBuilder::with_schema_said(
        subject.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID)?,
    )
    .subject_nonce(salt_nonce(0xdb)?)
    .registry(reg.registry_said.clone())
    .untargeted_attributes(&format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{}"]}}"#,
        did_uri.as_str()
    ))?
    .rules_json(DESIGNATED_ALIASES_PRIVATE_RULES_JSON)?
    .build()?;
    let iss = subject.anchor_v1_issuance(
        &reg.registry_said,
        private_no_top_u.said(),
        T_2026_10_01,
        None,
    )?;

    let kel_bytes = subject.stream_bytes();
    let frames: [&[u8]; 4] = [
        &kel_bytes,
        &reg.vcp_frame,
        &iss.iss_frame,
        private_no_top_u.as_bytes(),
    ];
    let bundle_verdict = verifier.verify_did_webs_bundle(&did_uri, &did_json, &frames, None)?;
    assert_eq!(bundle_verdict.lifecycle, DidLifecycleStatus::Active);
    assert_eq!(bundle_verdict.aid, subject.aid);
    Ok(())
}

fn build_malformed_designated_aliases_candidates(
    subject_aid: &Identifier<'static>,
    registry_said: &Said<'static>,
    did_str: &str,
) -> Result<Vec<(&'static str, SerializedAcdc)>, TestError> {
    let public_schema = parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?;
    let private_schema = parse_said(DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID)?;
    let attrs = format!(r#"{{"dt":"{T_2026_10_01}","ids":["{did_str}"]}}"#);
    let altered_public_rules = DESIGNATED_ALIASES_PUBLIC_RULES_JSON.replace(
        "accurate as of the date specified.",
        "tampered disclaimer sentence.",
    );
    let altered_private_rules = DESIGNATED_ALIASES_PRIVATE_RULES_JSON.replace(
        "accurate as of the date specified.",
        "tampered disclaimer sentence.",
    );

    let missing_r_pub = AcdcBuilder::with_schema_said(subject_aid.clone(), public_schema.clone())
        .registry(registry_said.clone())
        .untargeted_attributes(&attrs)?
        .build()?;
    let missing_r_priv = AcdcBuilder::with_schema_said(subject_aid.clone(), private_schema.clone())
        .registry(registry_said.clone())
        .untargeted_attributes(&attrs)?
        .build()?;
    let altered_r_pub = AcdcBuilder::with_schema_said(subject_aid.clone(), public_schema.clone())
        .registry(registry_said.clone())
        .untargeted_attributes(&attrs)?
        .rules_json(&altered_public_rules)?
        .build()?;
    let altered_r_priv = AcdcBuilder::with_schema_said(subject_aid.clone(), private_schema)
        .registry(registry_said.clone())
        .untargeted_attributes(&attrs)?
        .rules_json(&altered_private_rules)?
        .build()?;
    let targeted_pub = AcdcBuilder::with_schema_said(subject_aid.clone(), public_schema.clone())
        .registry(registry_said.clone())
        .targeted_attributes(subject_aid.clone(), Some(&attrs))?
        .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
        .build()?;
    let public_with_top_u = AcdcBuilder::with_schema_said(subject_aid.clone(), public_schema)
        .nonce(salt_nonce(0xdc)?)
        .registry(registry_said.clone())
        .untargeted_attributes(&attrs)?
        .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
        .build()?;

    Ok(vec![
        ("public-missing-r", missing_r_pub),
        ("private-missing-r", missing_r_priv),
        ("public-altered-r", altered_r_pub),
        ("private-altered-r", altered_r_priv),
        ("public-targeted-a-i", targeted_pub),
        ("public-with-top-level-u", public_with_top_u),
    ])
}

#[test]
#[cfg_attr(miri, ignore)]
fn agy_m1_designated_aliases_missing_or_altered_rules_targeted_or_public_nonce_rejected()
-> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_json = build_single_key_did_json(&did_uri, &subject.current.verifying)?;

    let reg = subject.issue_v1_registry(0xdd, None)?;
    let candidates = build_malformed_designated_aliases_candidates(
        &subject.aid,
        &reg.registry_said,
        did_uri.as_str(),
    )?;
    let mut tel_frames = vec![reg.vcp_frame];
    for (_label, acdc) in &candidates {
        tel_frames.push(
            subject
                .anchor_v1_issuance(&reg.registry_said, acdc.said(), T_2026_10_01, None)?
                .iss_frame,
        );
    }

    let kel_bytes = subject.stream_bytes();
    for (label, acdc) in &candidates {
        let mut frames: Vec<&[u8]> = vec![&kel_bytes];
        frames.extend(tel_frames.iter().map(Vec::as_slice));
        frames.push(acdc.as_bytes());
        let outcome = verifier.verify_did_webs_bundle(&did_uri, &did_json, &frames, None);
        assert!(
            matches!(
                outcome,
                Err(DidWebsVerifyError::MissingOrRevokedDesignatedAliases)
            ),
            "{label} must fail with MissingOrRevokedDesignatedAliases, got {outcome:?}"
        );
    }
    Ok(())
}

fn assert_forged_did_metadata_and_controller_mismatch(
    verifier: &Verifier,
    did_uri: &DidWebsUri,
    vm: &Value,
    frames: &[&[u8]],
) -> TestOutcome {
    let did_str = did_uri.as_str();
    let forged_docs = [
        (
            "metadata.versionId=999",
            json!({
                "didDocument": { "id": did_str, "verificationMethod": [vm] },
                "didDocumentMetadata": { "versionId": "999" },
            }),
        ),
        (
            "metadata.equivalentId=evil",
            json!({
                "didDocument": { "id": did_str, "verificationMethod": [vm] },
                "didDocumentMetadata": { "equivalentId": ["did:web:evil.example"] },
            }),
        ),
        (
            "metadata.canonicalId=evil",
            json!({
                "didDocument": { "id": did_str, "verificationMethod": [vm] },
                "didDocumentMetadata": { "canonicalId": "did:web:evil.example" },
            }),
        ),
        (
            "metadata.keriThreshold=2",
            json!({
                "didDocument": { "id": did_str, "verificationMethod": [vm] },
                "didDocumentMetadata": { "keriThreshold": "2" },
            }),
        ),
        (
            "didDocument.controller=evil-bare",
            json!({
                "id": did_str,
                "controller": "did:web:evil.example",
                "verificationMethod": [vm],
            }),
        ),
        (
            "didDocument.controller=evil-envelope",
            json!({
                "didDocument": {
                    "id": did_str,
                    "controller": "did:web:evil.example",
                    "verificationMethod": [vm],
                },
                "didDocumentMetadata": {},
            }),
        ),
    ];

    for (label, doc_val) in forged_docs {
        let raw = serde_json::to_vec(&doc_val)?;
        let outcome = verifier.verify_did_webs_bundle(did_uri, &raw, frames, None);
        assert!(
            matches!(outcome, Err(DidWebsVerifyError::DocumentStateMismatch)),
            "{label} must fail with DocumentStateMismatch, got {outcome:?}"
        );
    }
    Ok(())
}

fn assert_wrong_type_did_metadata_and_controller_malformed(
    verifier: &Verifier,
    did_uri: &DidWebsUri,
    vm: &Value,
    frames: &[&[u8]],
) -> TestOutcome {
    let did_str = did_uri.as_str();
    let malformed_docs = [
        (
            "metadata.versionId-int",
            json!({
                "didDocument": { "id": did_str, "verificationMethod": [vm] },
                "didDocumentMetadata": { "versionId": 999 },
            }),
        ),
        (
            "metadata.equivalentId-int",
            json!({
                "didDocument": { "id": did_str, "verificationMethod": [vm] },
                "didDocumentMetadata": { "equivalentId": 123 },
            }),
        ),
        (
            "metadata.canonicalId-int",
            json!({
                "didDocument": { "id": did_str, "verificationMethod": [vm] },
                "didDocumentMetadata": { "canonicalId": 123 },
            }),
        ),
        (
            "metadata.keriThreshold-bool",
            json!({
                "didDocument": { "id": did_str, "verificationMethod": [vm] },
                "didDocumentMetadata": { "keriThreshold": true },
            }),
        ),
        (
            "didDocument.controller-int",
            json!({
                "id": did_str,
                "controller": 123,
                "verificationMethod": [vm],
            }),
        ),
    ];

    for (label, doc_val) in malformed_docs {
        let raw = serde_json::to_vec(&doc_val)?;
        let outcome = verifier.verify_did_webs_bundle(did_uri, &raw, frames, None);
        assert!(
            matches!(outcome, Err(DidWebsVerifyError::MalformedDidJson)),
            "{label} must fail with MalformedDidJson, got {outcome:?}"
        );
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn claude_m1_did_webs_forged_metadata_and_top_level_controller_rejected() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_str = did_uri.as_str();

    let reg = subject.issue_v1_registry(0xde, None)?;
    let alias = AcdcBuilder::with_schema_said(
        subject.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(reg.registry_said.clone())
    .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","ids":["{did_str}"]}}"#))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let iss = subject.anchor_v1_issuance(&reg.registry_said, alias.said(), T_2026_10_01, None)?;

    let kel_bytes = subject.stream_bytes();
    let frames: [&[u8]; 4] = [&kel_bytes, &reg.vcp_frame, &iss.iss_frame, alias.as_bytes()];
    let vm = jwk_verification_method(
        did_str,
        &format!("#{}", subject.current.verifying.to_qb64()),
        &subject.current.verifying,
    )?;

    assert_forged_did_metadata_and_controller_mismatch(&verifier, &did_uri, &vm, &frames)?;
    assert_wrong_type_did_metadata_and_controller_malformed(&verifier, &did_uri, &vm, &frames)?;
    Ok(())
}

fn build_weighted_conditional_proof_doc(
    did_str: &str,
    aid_str: &str,
    keys: [&VerifyingKey<'static>; 3],
    first_weight: u64,
) -> Result<Vec<u8>, TestError> {
    let vm0 = jwk_verification_method(did_str, &format!("#{}", keys[0].to_qb64()), keys[0])?;
    let vm1 = jwk_verification_method(did_str, &format!("#{}", keys[1].to_qb64()), keys[1])?;
    let vm2 = jwk_verification_method(did_str, &format!("#{}", keys[2].to_qb64()), keys[2])?;
    Ok(serde_json::to_vec(&json!({
        "id": did_str,
        "verificationMethod": [
            vm0,
            vm1,
            vm2,
            {
                "id": format!("#{aid_str}"),
                "type": "ConditionalProof2022",
                "controller": did_str,
                "threshold": 6,
                "conditionWeightedThreshold": [
                    { "condition": format!("#{}", keys[0].to_qb64()), "weight": first_weight },
                    { "condition": format!("#{}", keys[1].to_qb64()), "weight": 2 },
                    { "condition": format!("#{}", keys[2].to_qb64()), "weight": 1 },
                ],
            },
        ],
        "alsoKnownAs": [did_str],
    }))?)
}

struct WeightedDidWebsBundle {
    aid: Identifier<'static>,
    aid_str: String,
    did_uri: DidWebsUri,
    verifying_keys: [VerifyingKey<'static>; 3],
    frames: [Vec<u8>; 6],
}

fn build_weighted_did_webs_bundle() -> Result<WeightedDidWebsBundle, TestError> {
    let keys = [generate_key()?, generate_key()?, generate_key()?];
    let nexts = [generate_key()?, generate_key()?, generate_key()?];
    let weighted = SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![vec![
        Weight::new(1, 2)?,
        Weight::new(1, 3)?,
        Weight::new(1, 6)?,
    ]])?);
    let verifying_keys = [
        keys[0].verifying.clone(),
        keys[1].verifying.clone(),
        keys[2].verifying.clone(),
    ];
    let genesis = InceptionBuilder::new()
        .keys(verifying_keys.to_vec())
        .threshold(weighted.clone())
        .next_keys(nexts.into_iter().map(|slot| slot.next_digest).collect())
        .next_threshold(weighted)
        .build()?;
    let aid = genesis
        .identifier()
        .ok_or("missing weighted genesis identifier")?;
    let aid_str = identifier_qb64(&aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;

    let vcp = RegistryInceptionBuilder::new(aid.clone(), salt_nonce(0xe1)?)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let reg_said = vcp.said().clone();
    let alias = AcdcBuilder::with_schema_said(
        aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(reg_said.clone())
    .untargeted_attributes(&format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{}"]}}"#,
        did_uri.as_str()
    ))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let iss = IssueBuilder::new(alias.said().clone(), reg_said.clone(), T_2026_10_01).build()?;

    let ixn_vcp = InteractionBuilder::new()
        .prefix(aid.clone())
        .prior_event_said(genesis.said().clone())
        .sn(1)
        .anchors(vec![registry_event_seal(&reg_said, 0, vcp.said())])
        .build()?;
    let ixn_iss = InteractionBuilder::new()
        .prefix(aid.clone())
        .prior_event_said(ixn_vcp.said().clone())
        .sn(2)
        .anchors(vec![registry_event_seal(alias.said(), 0, iss.said())])
        .build()?;

    let signers = [
        (0_u32, &keys[0].pair),
        (1_u32, &keys[1].pair),
        (2_u32, &keys[2].pair),
    ];
    let frames = [
        sign_kel_frame(&genesis, &signers, &[])?,
        sign_kel_frame(&ixn_vcp, &signers, &[])?,
        sign_kel_frame(&ixn_iss, &signers, &[])?,
        v1_tel_source_frame(&vcp, 1, ixn_vcp.said())?,
        v1_tel_source_frame(&iss, 2, ixn_iss.said())?,
        alias.as_bytes().to_vec(),
    ];
    Ok(WeightedDidWebsBundle {
        aid,
        aid_str,
        did_uri,
        verifying_keys,
        frames,
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn claude_m4_did_webs_weighted_threshold_conditional_proof_golden_guard() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let bundle = build_weighted_did_webs_bundle()?;
    let frame_refs: Vec<&[u8]> = bundle.frames.iter().map(Vec::as_slice).collect();
    let key_refs = [
        &bundle.verifying_keys[0],
        &bundle.verifying_keys[1],
        &bundle.verifying_keys[2],
    ];

    let golden_doc = build_weighted_conditional_proof_doc(
        bundle.did_uri.as_str(),
        &bundle.aid_str,
        key_refs,
        3,
    )?;
    let verdict =
        verifier.verify_did_webs_bundle(&bundle.did_uri, &golden_doc, &frame_refs, None)?;
    assert_eq!(verdict.aid, bundle.aid);
    assert_eq!(verdict.lifecycle, DidLifecycleStatus::Active);
    assert_eq!(verdict.version_sn, 2);

    let tampered_weight_doc = build_weighted_conditional_proof_doc(
        bundle.did_uri.as_str(),
        &bundle.aid_str,
        key_refs,
        4,
    )?;
    assert!(matches!(
        verifier.verify_did_webs_bundle(&bundle.did_uri, &tampered_weight_doc, &frame_refs, None),
        Err(DidWebsVerifyError::DocumentStateMismatch)
    ));
    Ok(())
}

fn assert_withheld_revocation_in_dossier_guard(verifier: &Verifier) -> TestOutcome {
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut ev_issuer = ControlledLedger::incept_unwitnessed()?;
    let dossier_schema_said = synthetic_said(b"s4a-claude-l1-dossier-schema")?;
    let ev_schema_said = synthetic_said(b"s4a-claude-l1-ev-schema")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let ev_schema = SaidPinnedSchema::from_said(ev_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 2] = [&dossier_schema, &ev_schema];

    let reg = ev_issuer.issue_v1_registry(0xe2, None)?;
    let ev = AcdcBuilder::with_schema_said(ev_issuer.aid.clone(), ev_schema_said.clone())
        .registry(reg.registry_said.clone())
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","claim":"withheld"}}"#))?
        .build()?;
    let iss = ev_issuer.anchor_v1_issuance(&reg.registry_said, ev.said(), T_2026_10_01, None)?;
    let issuer_kel_pre = ev_issuer.stream_bytes();

    let edge = EdgeRule::new("ev_0", ev.said().clone())
        .with_schema(ev_schema_said)
        .with_operator(EdgeOperator::Ni2I);
    let root_dossier = AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said)
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_02}"}}"#))?
        .edges(None, std::slice::from_ref(&edge))?
        .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: root_dossier.said().clone(),
        }],
        None,
    )?;
    let curator_kel = curator.stream_bytes();
    let horizon = DossierHorizon::CurrentHead {
        eval_time: UtcTimestamp::parse(T_2026_10_05)?,
    };
    let tel_without_rev: [&[u8]; 2] = [&reg.vcp_frame, &iss.iss_frame];
    let kels_pre: [&[u8]; 2] = [&curator_kel, &issuer_kel_pre];

    let pre_pres = DossierPresentation {
        root_dossier_json: root_dossier.as_bytes(),
        evidentia_acdc_jsons: &[ev.as_bytes()],
        kel_streams: &kels_pre,
        tel_frames: &tel_without_rev,
        blindable_openings: &[],
        schemas: &schemas,
        custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
        freshness_rules: &[],
        derivative: None,
    };
    assert!(matches!(
        verifier.verify_dossier(&pre_pres, horizon)?,
        DossierOutcome::Valid(_)
    ));

    let _rev_f = ev_issuer.anchor_v1_revocation(
        &reg.registry_said,
        ev.said(),
        iss.iss_event.said(),
        T_2026_10_02,
        None,
    )?;
    let issuer_kel_post = ev_issuer.stream_bytes();
    let kels_post: [&[u8]; 2] = [&curator_kel, &issuer_kel_post];
    let withheld_out = verifier.verify_dossier(
        &DossierPresentation {
            kel_streams: &kels_post,
            ..pre_pres
        },
        horizon,
    );
    assert!(
        matches!(
            withheld_out,
            Ok(DossierOutcome::Indeterminate(
                IndeterminateReason::MissingEvidence(_)
            ))
        ),
        "withheld KEL-sealed revocation in dossier must return Indeterminate(MissingEvidence), got {withheld_out:?}"
    );
    Ok(())
}

fn assert_withheld_revocation_in_did_webs_guard(verifier: &Verifier) -> TestOutcome {
    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_json = build_single_key_did_json(&did_uri, &subject.current.verifying)?;

    let reg = subject.issue_v1_registry(0xe3, None)?;
    let alias = AcdcBuilder::with_schema_said(
        subject.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(reg.registry_said.clone())
    .untargeted_attributes(&format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{}"]}}"#,
        did_uri.as_str()
    ))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let iss = subject.anchor_v1_issuance(&reg.registry_said, alias.said(), T_2026_10_01, None)?;
    let kel_pre = subject.stream_bytes();
    let pre_frames: [&[u8]; 4] = [&kel_pre, &reg.vcp_frame, &iss.iss_frame, alias.as_bytes()];
    assert!(
        verifier
            .verify_did_webs_bundle(&did_uri, &did_json, &pre_frames, None)
            .is_ok()
    );

    let _rev_f = subject.anchor_v1_revocation(
        &reg.registry_said,
        alias.said(),
        iss.iss_event.said(),
        T_2026_10_02,
        None,
    )?;
    let kel_post = subject.stream_bytes();
    let withheld_frames: [&[u8]; 4] = [&kel_post, &reg.vcp_frame, &iss.iss_frame, alias.as_bytes()];
    let withheld_out = verifier.verify_did_webs_bundle(&did_uri, &did_json, &withheld_frames, None);
    assert!(
        matches!(
            withheld_out,
            Err(DidWebsVerifyError::MissingOrRevokedDesignatedAliases)
        ),
        "withheld KEL-sealed revocation in did:webs must return MissingOrRevokedDesignatedAliases, got {withheld_out:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn claude_l1_withheld_kel_sealed_revocation_guards_for_dossier_and_did_webs() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    assert_withheld_revocation_in_dossier_guard(&verifier)?;
    assert_withheld_revocation_in_did_webs_guard(&verifier)?;
    Ok(())
}

// ===========================================================================
// 7. Deterministic Mutation-Closure Suite (`blinded_opening`, `caveat`,
//    `designated_aliases_rules`, `did_document`)
// ===========================================================================

fn empty_noncer() -> Result<Noncer<'static>, TestError> {
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Empty)
        .with_raw(Cow::<[u8]>::Borrowed(&[]))?
        .build()?
        .into_static())
}

#[test]
#[cfg_attr(miri, ignore)]
fn mutant_blinded_opening_bound_sextuple_placeholder_sn0_vs_nonzero_sn() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_json = build_single_key_did_json(&did_uri, &subject.current.verifying)?;

    let rip = BlindableRegistryInceptionBuilder::new(
        subject.aid.clone(),
        salt_nonce(0xe4)?,
        T_2026_10_01,
    )
    .build()?;
    let reg_said = rip.said().clone();
    let alias = AcdcBuilder::with_schema_said(
        subject.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID)?,
    )
    .nonce(salt_nonce(0xe5)?)
    .registry(reg_said.clone())
    .untargeted_attributes(&format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{}"]}}"#,
        did_uri.as_str()
    ))?
    .rules_json(DESIGNATED_ALIASES_PRIVATE_RULES_JSON)?
    .build()?;

    let salt_matter = Salt::from_qb64("0ABibGluZHNhbHQwMDAwMDAx")?;
    let placeholder_block = BlindingSalt::new(&salt_matter).blind(
        Number::new(1),
        TransactionDisclosure {
            acdc: Some(alias.said().clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        Some(KeyStateBinding::Placeholder),
    )?;
    let blid = placeholder_block.blid(DigestCode::Blake3_256)?;
    let bup = BlindedStateUpdateBuilder::new(
        reg_said.clone(),
        1,
        reg_said.clone(),
        T_2026_10_01,
        blid.clone(),
    )
    .build()?;
    let anchor = subject.append_interaction(
        vec![
            registry_event_seal(&reg_said, 0, rip.said()),
            registry_event_seal(&reg_said, 1, bup.said()),
        ],
        None,
    )?;

    let src = TelSource::new(Number::new(u128::from(anchor.sn)), anchor.said);
    let rip_f = sign_blindable_event_with_attachments(&subject, &rip, &src, None, None)?;
    let kel_bytes = subject.stream_bytes();

    let sn0_sextuple = BoundStateSextuple {
        blid: blid.as_matter().clone(),
        uuid: placeholder_block.uuid,
        acdc: noncer_from_said(alias.said())?,
        state: Labeler::from_text("issued")?,
        bound_sn: Number::new(0),
        bound_said: empty_noncer()?,
    };
    let sn0_group = BoundStateSextuples::from_sextuples(std::slice::from_ref(&sn0_sextuple))?;
    let bup_sn0_f =
        sign_blindable_event_with_attachments(&subject, &bup, &src, None, Some(&sn0_group))?;
    let ok_frames: [&[u8]; 4] = [&kel_bytes, &rip_f, &bup_sn0_f, alias.as_bytes()];
    let bundle_verdict = verifier.verify_did_webs_bundle(&did_uri, &did_json, &ok_frames, None)?;
    assert_eq!(bundle_verdict.lifecycle, DidLifecycleStatus::Active);
    assert_eq!(bundle_verdict.aid, subject.aid);

    for bad_sn in [1_u128, 2_u128] {
        let bad_sextuple = BoundStateSextuple {
            bound_sn: Number::new(bad_sn),
            ..sn0_sextuple.clone()
        };
        let bad_group = BoundStateSextuples::from_sextuples(std::slice::from_ref(&bad_sextuple))?;
        let bup_bad_f =
            sign_blindable_event_with_attachments(&subject, &bup, &src, None, Some(&bad_group))?;
        let bad_frames: [&[u8]; 4] = [&kel_bytes, &rip_f, &bup_bad_f, alias.as_bytes()];
        let outcome = verifier.verify_did_webs_bundle(&did_uri, &did_json, &bad_frames, None);
        assert!(
            matches!(
                &outcome,
                Err(DidWebsVerifyError::KeriStream(VerifyError::BlindedOpening(err)))
                    if matches!(**err, BlindedOpeningError::UnnamedKeyEvent { sn } if sn == bad_sn)
            ),
            "empty bound_said at sn={bad_sn} must fail with UnnamedKeyEvent, got {outcome:?}"
        );
    }
    Ok(())
}

fn assert_caveat_time_window_boundaries(caveats: &CaveatSet, base_query: &AuthorizationQuery<'_>) {
    assert_eq!(
        caveats.evaluate(&AuthorizationQuery {
            eval_unix_s: 999,
            ..*base_query
        }),
        Err(CaveatDenial::NotYetValid)
    );
    assert_eq!(
        caveats.evaluate(&AuthorizationQuery {
            eval_unix_s: 1_000,
            ..*base_query
        }),
        Ok(())
    );
    assert_eq!(
        caveats.evaluate(&AuthorizationQuery {
            eval_unix_s: 1_999,
            ..*base_query
        }),
        Ok(())
    );
    for expired_ts in [2_000_u64, 2_001_u64] {
        assert_eq!(
            caveats.evaluate(&AuthorizationQuery {
                eval_unix_s: expired_ts,
                ..*base_query
            }),
            Err(CaveatDenial::Expired)
        );
    }
}

#[test]
fn mutant_caveat_collection_is_empty_and_deterministic_evaluate_axes() -> TestOutcome {
    let member_aud = synthetic_identifier(0xe6)?;
    let outsider_aud = synthetic_identifier(0xe7)?;
    let acme_prefix = ResourcePrefix::parse("/orgs/acme")?;
    let usd_100 = NumericCeiling::from_name("usd", 100)?;

    assert!(AudienceSet::from_identifiers([]).is_empty());
    assert!(!AudienceSet::from_identifiers([member_aud.clone()]).is_empty());
    assert!(PrefixSet::from_prefixes([]).is_empty());
    assert!(!PrefixSet::from_prefixes([acme_prefix.clone()]).is_empty());
    assert!(CeilingSet::try_from_ceilings([])?.is_empty());
    assert!(!CeilingSet::try_from_ceilings([usd_100])?.is_empty());

    let caveats = CaveatSet::new(
        AudienceScope::Restricted {
            allowed: AudienceSet::from_identifiers([member_aud.clone()]),
        },
        ResourceScope::Prefixes {
            allowed: PrefixSet::from_prefixes([acme_prefix]),
        },
        CeilingSet::try_from_ceilings([usd_100])?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0b0110),
            not_before_unix_s: 1_000,
            expires_at_unix_s: 2_000,
            remaining_delegation_depth: 2,
        },
    );
    let base_query = AuthorizationQuery {
        target_audience: &member_aud,
        target_resource_path: "/orgs/acme/repos",
        required_ops: OpBitmask::new(0b0010),
        requested_spends: &[],
        eval_unix_s: 1_500,
    };
    assert_caveat_time_window_boundaries(&caveats, &base_query);

    assert_eq!(caveats.evaluate(&base_query), Ok(()));
    assert_eq!(
        caveats.evaluate(&AuthorizationQuery {
            target_audience: &outsider_aud,
            ..base_query
        }),
        Err(CaveatDenial::AudienceDenied)
    );
    assert_eq!(
        caveats.evaluate(&AuthorizationQuery {
            target_resource_path: "/orgs/beta",
            ..base_query
        }),
        Err(CaveatDenial::ResourceDenied)
    );
    for denied_ops in [0_u64, 0b0001_u64, 0b0111_u64] {
        assert_eq!(
            caveats.evaluate(&AuthorizationQuery {
                required_ops: OpBitmask::new(denied_ops),
                ..base_query
            }),
            Err(CaveatDenial::OperationDenied)
        );
    }
    assert_eq!(
        caveats.evaluate(&AuthorizationQuery {
            required_ops: OpBitmask::new(0b0110),
            ..base_query
        }),
        Ok(())
    );
    Ok(())
}

#[test]
fn mutant_caveat_core_verify_attenuation_isolated_single_axis_widenings() {
    let parent = CaveatCore {
        allowed_ops: OpBitmask::new(0b0110),
        not_before_unix_s: 1_000,
        expires_at_unix_s: 2_000,
        remaining_delegation_depth: 2,
    };
    let exact_child = CaveatCore {
        remaining_delegation_depth: 1,
        ..parent
    };
    assert_eq!(parent.verify_attenuation(exact_child), Ok(exact_child));

    let widened_ops_overlap = CaveatCore {
        allowed_ops: OpBitmask::new(0b0111),
        ..exact_child
    };
    let widened_ops_disjoint = CaveatCore {
        allowed_ops: OpBitmask::new(0b1000),
        ..exact_child
    };
    let widened_not_before = CaveatCore {
        not_before_unix_s: 999,
        ..exact_child
    };
    let widened_expires_at = CaveatCore {
        expires_at_unix_s: 2_001,
        ..exact_child
    };

    for widened in [
        widened_ops_overlap,
        widened_ops_disjoint,
        widened_not_before,
        widened_expires_at,
    ] {
        assert_eq!(
            parent.verify_attenuation(widened),
            Err(AttenuationViolation::AuthorityWidened)
        );
    }
}

fn build_n_audiences(count: usize) -> Result<Vec<Identifier<'static>>, TestError> {
    (1..=count)
        .map(|idx| synthetic_identifier(u8::try_from(idx)?))
        .collect()
}

fn build_n_prefixes(count: usize) -> Result<Vec<ResourcePrefix>, TestError> {
    (0..count)
        .map(|idx| Ok(ResourcePrefix::parse(&format!("/orgs/p{idx:02}"))?))
        .collect()
}

fn build_n_ceilings(count: usize) -> Result<Vec<NumericCeiling>, TestError> {
    (0..count)
        .map(|idx| Ok(NumericCeiling::from_name(&format!("d{idx:02}"), 100)?))
        .collect()
}

fn assert_budget_exceeded_for_count(count: usize, limits: JsonLimits) -> TestOutcome {
    let core = CaveatCore {
        allowed_ops: OpBitmask::new(1),
        not_before_unix_s: 10,
        expires_at_unix_s: 20,
        remaining_delegation_depth: 1,
    };
    let one_aud = AudienceSet::from_identifiers(build_n_audiences(1)?);
    let one_res = PrefixSet::from_prefixes(build_n_prefixes(1)?);
    let one_ceil = CeilingSet::try_from_ceilings(build_n_ceilings(1)?)?;

    let auds = build_n_audiences(count)?;
    let prefixes = build_n_prefixes(count)?;
    let ceilings = build_n_ceilings(count)?;

    let over_aud = CaveatSet::new(
        AudienceScope::Restricted {
            allowed: AudienceSet::from_identifiers(auds.clone()),
        },
        ResourceScope::Prefixes {
            allowed: one_res.clone(),
        },
        one_ceil.clone(),
        core,
    );
    let over_res = CaveatSet::new(
        AudienceScope::Restricted {
            allowed: one_aud.clone(),
        },
        ResourceScope::Prefixes {
            allowed: PrefixSet::from_prefixes(prefixes.clone()),
        },
        one_ceil,
        core,
    );
    let over_ceil = CaveatSet::new(
        AudienceScope::Restricted { allowed: one_aud },
        ResourceScope::Prefixes { allowed: one_res },
        CeilingSet::try_from_ceilings(ceilings)?,
        core,
    );
    for over in [&over_aud, &over_res, &over_ceil] {
        assert_eq!(
            over.validate_for_mint(),
            Err(CaveatDecodeError::BudgetExceeded)
        );
        assert_eq!(
            over.encode_json_value(),
            Err(CaveatDecodeError::BudgetExceeded)
        );
    }

    let one_aud_str = format!(r#""{}""#, identifier_qb64(&auds[0]));
    let aud_list = auds
        .iter()
        .map(|id| format!(r#""{}""#, identifier_qb64(id)))
        .collect::<Vec<_>>()
        .join(",");
    let res_list = prefixes
        .iter()
        .map(|p| format!(r#""{}""#, p.as_str()))
        .collect::<Vec<_>>()
        .join(",");
    let ceil_list = (0..count)
        .map(|idx| format!(r#"{{"dimension":"d{idx:02}","max_value":100}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let tail = r#""allowed_ops":1,"not_before_unix_s":10,"expires_at_unix_s":20,"remaining_delegation_depth":1"#;
    let wire_payloads = [
        format!(
            r#"{{"caveats":{{"audiences":[{aud_list}],"resources":["/orgs/p00"],"ceilings":[{{"dimension":"d00","max_value":100}}],{tail}}}}}"#
        ),
        format!(
            r#"{{"caveats":{{"audiences":[{one_aud_str}],"resources":[{res_list}],"ceilings":[{{"dimension":"d00","max_value":100}}],{tail}}}}}"#
        ),
        format!(
            r#"{{"caveats":{{"audiences":[{one_aud_str}],"resources":["/orgs/p00"],"ceilings":[{ceil_list}],{tail}}}}}"#
        ),
    ];
    for wire in wire_payloads {
        let view = JsonObjectView::parse(wire.as_bytes(), limits)?;
        assert_eq!(
            CaveatSet::from_attributes_view(&view),
            Err(CaveatDecodeError::BudgetExceeded)
        );
    }
    Ok(())
}

#[test]
fn mutant_caveat_validate_for_mint_and_wire_decode_16_17_18_boundaries() -> TestOutcome {
    let limits = JsonLimits::new(16_384, 64);
    let caveat_16 = CaveatSet::new(
        AudienceScope::Restricted {
            allowed: AudienceSet::from_identifiers(build_n_audiences(16)?),
        },
        ResourceScope::Prefixes {
            allowed: PrefixSet::from_prefixes(build_n_prefixes(16)?),
        },
        CeilingSet::try_from_ceilings(build_n_ceilings(16)?)?,
        CaveatCore {
            allowed_ops: OpBitmask::new(0b0101),
            not_before_unix_s: 100,
            expires_at_unix_s: 200,
            remaining_delegation_depth: 3,
        },
    );
    assert_eq!(caveat_16.validate_for_mint(), Ok(()));
    let encoded_16 = caveat_16.encode_json_value()?;
    let wrapped_16 = format!(r#"{{"caveats":{encoded_16}}}"#);
    let parsed_16 = JsonObjectView::parse(wrapped_16.as_bytes(), limits)?;
    assert_eq!(
        CaveatSet::from_attributes_view(&parsed_16),
        Ok(Some(caveat_16))
    );

    assert_budget_exceeded_for_count(17, limits)?;
    assert_budget_exceeded_for_count(18, limits)?;
    Ok(())
}

#[test]
fn mutant_designated_aliases_rules_direct_check_clauses_extra_and_missing_d() -> TestOutcome {
    let limits = JsonLimits::new(4096, 32);
    assert_eq!(DesignatedAliasesRules::PUBLIC.clauses().len(), 4);
    assert_eq!(DesignatedAliasesRules::PRIVATE.clauses().len(), 5);

    let pub_view = JsonObjectView::parse(DESIGNATED_ALIASES_PUBLIC_RULES_JSON.as_bytes(), limits)?;
    let priv_view =
        JsonObjectView::parse(DESIGNATED_ALIASES_PRIVATE_RULES_JSON.as_bytes(), limits)?;
    assert_eq!(DesignatedAliasesRules::PUBLIC.check(&pub_view), Ok(()));
    assert_eq!(DesignatedAliasesRules::PRIVATE.check(&priv_view), Ok(()));
    assert_eq!(
        DesignatedAliasesRules::PRIVATE.check(&pub_view),
        Err(AlteredDesignatedAliasesRules)
    );
    assert_eq!(
        DesignatedAliasesRules::PUBLIC.check(&priv_view),
        Err(AlteredDesignatedAliasesRules)
    );

    let with_extra_top = format!(
        "{},\"rogueClause\":{{\"l\":\"extra\"}}}}",
        DESIGNATED_ALIASES_PUBLIC_RULES_JSON
            .strip_suffix('}')
            .ok_or("missing closing brace")?
    );
    let extra_top_view = JsonObjectView::parse(with_extra_top.as_bytes(), limits)?;
    assert_eq!(
        DesignatedAliasesRules::PUBLIC.check(&extra_top_view),
        Err(AlteredDesignatedAliasesRules)
    );

    let with_extra_inner = DESIGNATED_ALIASES_PUBLIC_RULES_JSON.replace(
        "\"termsOfUse\":{\"l\":",
        "\"termsOfUse\":{\"extra\":\"1\",\"l\":",
    );
    let extra_inner_view = JsonObjectView::parse(with_extra_inner.as_bytes(), limits)?;
    assert_eq!(
        DesignatedAliasesRules::PUBLIC.check(&extra_inner_view),
        Err(AlteredDesignatedAliasesRules)
    );

    let missing_d = DESIGNATED_ALIASES_PUBLIC_RULES_JSON.replacen("\"d\":\"\",", "", 1);
    let missing_d_view = JsonObjectView::parse(missing_d.as_bytes(), limits)?;
    assert_eq!(
        DesignatedAliasesRules::PUBLIC.check(&missing_d_view),
        Err(AlteredDesignatedAliasesRules)
    );

    let numeric_d = DESIGNATED_ALIASES_PUBLIC_RULES_JSON.replacen("\"d\":\"\"", "\"d\":7", 1);
    let numeric_d_view = JsonObjectView::parse(numeric_d.as_bytes(), limits)?;
    assert_eq!(
        DesignatedAliasesRules::PUBLIC.check(&numeric_d_view),
        Err(AlteredDesignatedAliasesRules)
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum ExpectedAliasDossierVerdict {
    Admitted,
    RejectedStructure,
}

struct AliasDossierCase<'a> {
    credential: &'a SerializedAcdc,
    expected: ExpectedAliasDossierVerdict,
}

struct AliasDossierHarness<'a> {
    verifier: &'a Verifier,
    curator: &'a mut ControlledLedger,
    subject: &'a ControlledLedger,
    dossier_schema_said: &'a Said<'static>,
    schemas: &'a [&'a dyn CredentialSchema],
    tel_frames: &'a [Vec<u8>],
}

#[test]
#[cfg_attr(miri, ignore)]
fn mutant_designated_aliases_recomputed_acdc_rules_checked_end_to_end() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let dossier_schema_said = synthetic_said(b"s4a-mutant-alias-dossier-root")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 1] = [&dossier_schema];

    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let attrs = format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{}"]}}"#,
        did_uri.as_str()
    );
    let pub_schema = parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?;
    let reg = subject.issue_v1_registry(0xe8, None)?;

    let valid_pub = AcdcBuilder::with_schema_said(subject.aid.clone(), pub_schema.clone())
        .registry(reg.registry_said.clone())
        .untargeted_attributes(&attrs)?
        .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
        .build()?;
    let extra_top_rules = format!(
        "{},\"rogueClause\":{{\"l\":\"extra\"}}}}",
        DESIGNATED_ALIASES_PUBLIC_RULES_JSON
            .strip_suffix('}')
            .ok_or("missing closing brace")?
    );
    let tampered_extra_top = AcdcBuilder::with_schema_said(subject.aid.clone(), pub_schema.clone())
        .registry(reg.registry_said.clone())
        .untargeted_attributes(&attrs)?
        .rules_json(&extra_top_rules)?
        .build()?;
    let altered_text_rules = DESIGNATED_ALIASES_PUBLIC_RULES_JSON.replace(
        "expressed intent of the AID controller.",
        "tampered terms sentence.",
    );
    let tampered_clause_text = AcdcBuilder::with_schema_said(subject.aid.clone(), pub_schema)
        .registry(reg.registry_said.clone())
        .untargeted_attributes(&attrs)?
        .rules_json(&altered_text_rules)?
        .build()?;

    let mut tel_frames = vec![reg.vcp_frame];
    for cred in [&valid_pub, &tampered_extra_top, &tampered_clause_text] {
        tel_frames.push(
            subject
                .anchor_v1_issuance(&reg.registry_said, cred.said(), T_2026_10_01, None)?
                .iss_frame,
        );
    }

    let mut harness = AliasDossierHarness {
        verifier: &verifier,
        curator: &mut curator,
        subject: &subject,
        dossier_schema_said: &dossier_schema_said,
        schemas: &schemas,
        tel_frames: &tel_frames,
    };
    assert_alias_dossier_outcomes(
        &mut harness,
        &[
            AliasDossierCase {
                credential: &valid_pub,
                expected: ExpectedAliasDossierVerdict::Admitted,
            },
            AliasDossierCase {
                credential: &tampered_extra_top,
                expected: ExpectedAliasDossierVerdict::RejectedStructure,
            },
            AliasDossierCase {
                credential: &tampered_clause_text,
                expected: ExpectedAliasDossierVerdict::RejectedStructure,
            },
        ],
    )
}

fn assert_alias_dossier_outcomes(
    harness: &mut AliasDossierHarness<'_>,
    cases: &[AliasDossierCase<'_>],
) -> TestOutcome {
    let pub_schema = parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?;
    let horizon = DossierHorizon::CurrentHead {
        eval_time: UtcTimestamp::parse(T_2026_10_05)?,
    };
    let subject_kel = harness.subject.stream_bytes();
    let tel_refs: Vec<&[u8]> = harness.tel_frames.iter().map(Vec::as_slice).collect();

    for case in cases {
        let edge = EdgeRule::new("alias_ev", case.credential.said().clone())
            .with_schema(pub_schema.clone())
            .with_operator(EdgeOperator::Ni2I);
        let root_dossier = AcdcBuilder::with_schema_said(
            harness.curator.aid.clone(),
            harness.dossier_schema_said.clone(),
        )
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_02}"}}"#))?
        .edges(None, std::slice::from_ref(&edge))?
        .build()?;
        harness.curator.append_interaction(
            vec![Seal::Digest {
                d: root_dossier.said().clone(),
            }],
            None,
        )?;
        let curator_kel = harness.curator.stream_bytes();
        let kel_refs: [&[u8]; 2] = [&curator_kel, &subject_kel];
        let outcome = harness.verifier.verify_dossier(
            &DossierPresentation {
                root_dossier_json: root_dossier.as_bytes(),
                evidentia_acdc_jsons: &[case.credential.as_bytes()],
                kel_streams: &kel_refs,
                tel_frames: &tel_refs,
                blindable_openings: &[],
                schemas: harness.schemas,
                custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
                freshness_rules: &[],
                derivative: None,
            },
            horizon,
        );
        match case.expected {
            ExpectedAliasDossierVerdict::Admitted => {
                assert!(matches!(outcome, Ok(DossierOutcome::Valid(_))));
            }
            ExpectedAliasDossierVerdict::RejectedStructure => {
                assert!(matches!(
                    outcome,
                    Err(DossierVerifyError::SchemaStructuralViolation)
                ));
            }
        }
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn mutant_did_document_controller_array_empty_matching_and_mixed_rejections() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_str = did_uri.as_str();

    let reg = subject.issue_v1_registry(0xe9, None)?;
    let alias = AcdcBuilder::with_schema_said(
        subject.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(reg.registry_said.clone())
    .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","ids":["{did_str}"]}}"#))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let iss = subject.anchor_v1_issuance(&reg.registry_said, alias.said(), T_2026_10_01, None)?;

    let kel_bytes = subject.stream_bytes();
    let frames: [&[u8]; 4] = [&kel_bytes, &reg.vcp_frame, &iss.iss_frame, alias.as_bytes()];
    let vm = jwk_verification_method(
        did_str,
        &format!("#{}", subject.current.verifying.to_qb64()),
        &subject.current.verifying,
    )?;

    for valid_controller in [json!(did_str), json!([did_str])] {
        let ok_doc = serde_json::to_vec(&json!({
            "id": did_str,
            "controller": valid_controller,
            "verificationMethod": [vm],
        }))?;
        let bundle_verdict = verifier.verify_did_webs_bundle(&did_uri, &ok_doc, &frames, None)?;
        assert_eq!(bundle_verdict.did, did_uri);
    }

    for mismatched_controller in [
        json!([]),
        json!([did_str, "did:webs:evil.example:aid"]),
        json!(["did:webs:evil.example:aid", did_str]),
    ] {
        let bad_doc = serde_json::to_vec(&json!({
            "id": did_str,
            "controller": mismatched_controller,
            "verificationMethod": [vm],
        }))?;
        assert!(matches!(
            verifier.verify_did_webs_bundle(&did_uri, &bad_doc, &frames, None),
            Err(DidWebsVerifyError::DocumentStateMismatch)
        ));
    }

    let malformed_array_doc = serde_json::to_vec(&json!({
        "id": did_str,
        "controller": [123],
        "verificationMethod": [vm],
    }))?;
    assert!(matches!(
        verifier.verify_did_webs_bundle(&did_uri, &malformed_array_doc, &frames, None),
        Err(DidWebsVerifyError::MalformedDidJson)
    ));
    Ok(())
}

// ===========================================================================
// 8. Pass-B Final 30-Mutant Closure Suite (`did_document`, `did_webs`,
//    `dossier`, `kel_bundle`, `known_schemas`, `tel_ledger`)
// ===========================================================================

fn assert_two_key_weighted_keri_threshold_claims(verifier: &Verifier) -> TestOutcome {
    let k0 = generate_key()?;
    let k1 = generate_key()?;
    let n0 = generate_key()?;
    let n1 = generate_key()?;
    let half_half = SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![vec![
        Weight::new(1, 2)?,
        Weight::new(1, 2)?,
    ]])?);
    let genesis = InceptionBuilder::new()
        .keys(vec![k0.verifying.clone(), k1.verifying.clone()])
        .threshold(half_half.clone())
        .next_keys(vec![n0.next_digest, n1.next_digest])
        .next_threshold(half_half)
        .build()?;
    let aid = genesis.identifier().ok_or("missing two-key weighted aid")?;
    let aid_str = identifier_qb64(&aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_str = did_uri.as_str();

    let vcp = RegistryInceptionBuilder::new(aid.clone(), salt_nonce(0xea)?)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let alias = AcdcBuilder::with_schema_said(
        aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(vcp.said().clone())
    .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","ids":["{did_str}"]}}"#))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let iss = IssueBuilder::new(alias.said().clone(), vcp.said().clone(), T_2026_10_01).build()?;
    let ixn1 = InteractionBuilder::new()
        .prefix(aid.clone())
        .prior_event_said(genesis.said().clone())
        .sn(1)
        .anchors(vec![registry_event_seal(vcp.said(), 0, vcp.said())])
        .build()?;
    let ixn2 = InteractionBuilder::new()
        .prefix(aid)
        .prior_event_said(ixn1.said().clone())
        .sn(2)
        .anchors(vec![registry_event_seal(alias.said(), 0, iss.said())])
        .build()?;

    let signers = [(0_u32, &k0.pair), (1_u32, &k1.pair)];
    let f0 = sign_kel_frame(&genesis, &signers, &[])?;
    let f1 = sign_kel_frame(&ixn1, &signers, &[])?;
    let f2 = sign_kel_frame(&ixn2, &signers, &[])?;
    let vcp_f = v1_tel_source_frame(&vcp, 1, ixn1.said())?;
    let iss_f = v1_tel_source_frame(&iss, 2, ixn2.said())?;
    let frames: [&[u8]; 6] = [&f0, &f1, &f2, &vcp_f, &iss_f, alias.as_bytes()];

    let vm0 = jwk_verification_method(
        did_str,
        &format!("#{}", k0.verifying.to_qb64()),
        &k0.verifying,
    )?;
    let vm1 = jwk_verification_method(
        did_str,
        &format!("#{}", k1.verifying.to_qb64()),
        &k1.verifying,
    )?;
    let cond = json!({
        "id": format!("#{aid_str}"),
        "type": "ConditionalProof2022",
        "controller": did_str,
        "threshold": 2,
        "conditionWeightedThreshold": [
            { "condition": format!("#{}", k0.verifying.to_qb64()), "weight": 1 },
            { "condition": format!("#{}", k1.verifying.to_qb64()), "weight": 1 },
        ],
    });

    let valid_env = serde_json::to_vec(&json!({
        "didDocument": { "id": did_str, "verificationMethod": [vm0, vm1, cond] },
        "didDocumentMetadata": { "keriThreshold": ["1/2", "1/2"] },
    }))?;
    let bundle_verdict = verifier.verify_did_webs_bundle(&did_uri, &valid_env, &frames, None)?;
    assert_eq!(bundle_verdict.lifecycle, DidLifecycleStatus::Active);

    for bad_kt in [json!(["1-2", "1/2"]), json!([r#"1/2","1/2"#])] {
        let bad_env = serde_json::to_vec(&json!({
            "didDocument": { "id": did_str, "verificationMethod": [vm0, vm1, cond] },
            "didDocumentMetadata": { "keriThreshold": bad_kt },
        }))?;
        assert!(matches!(
            verifier.verify_did_webs_bundle(&did_uri, &bad_env, &frames, None),
            Err(DidWebsVerifyError::DocumentStateMismatch)
        ));
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn mutant_did_document_weighted_keri_threshold_empty_active_vm_and_relationships() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    assert_two_key_weighted_keri_threshold_claims(&verifier)?;

    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_str = did_uri.as_str();
    let reg = subject.issue_v1_registry(0xeb, None)?;
    let alias = AcdcBuilder::with_schema_said(
        subject.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(reg.registry_said.clone())
    .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","ids":["{did_str}"]}}"#))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let iss = subject.anchor_v1_issuance(&reg.registry_said, alias.said(), T_2026_10_01, None)?;
    let kel_bytes = subject.stream_bytes();
    let frames: [&[u8]; 4] = [&kel_bytes, &reg.vcp_frame, &iss.iss_frame, alias.as_bytes()];

    let empty_active_vm_doc = serde_json::to_vec(&json!({
        "id": did_str,
        "verificationMethod": [],
    }))?;
    assert!(matches!(
        verifier.verify_did_webs_bundle(&did_uri, &empty_active_vm_doc, &frames, None),
        Err(DidWebsVerifyError::DocumentStateMismatch)
    ));

    let key_qb64 = subject.current.verifying.to_qb64();
    let vm = jwk_verification_method(did_str, &format!("#{key_qb64}"), &subject.current.verifying)?;
    let valid_rel_doc = serde_json::to_vec(&json!({
        "id": did_str,
        "verificationMethod": [vm],
        "authentication": [format!("#{key_qb64}"), format!("{did_str}#{key_qb64}")],
    }))?;
    assert!(
        verifier
            .verify_did_webs_bundle(&did_uri, &valid_rel_doc, &frames, None)
            .is_ok()
    );

    let unknown_rel_doc = serde_json::to_vec(&json!({
        "id": did_str,
        "verificationMethod": [vm],
        "authentication": ["#unknown-key-id"],
    }))?;
    assert!(matches!(
        verifier.verify_did_webs_bundle(&did_uri, &unknown_rel_doc, &frames, None),
        Err(DidWebsVerifyError::DocumentStateMismatch)
    ));

    let non_array_rel_doc = serde_json::to_vec(&json!({
        "id": did_str,
        "verificationMethod": [vm],
        "authentication": "not-an-array",
    }))?;
    assert!(matches!(
        verifier.verify_did_webs_bundle(&did_uri, &non_array_rel_doc, &frames, None),
        Err(DidWebsVerifyError::MalformedDidJson)
    ));
    Ok(())
}

fn assert_did_webs_port_and_host_bounds(aid_str: &str) -> TestOutcome {
    let ok_port = DidWebsUri::parse(&format!("did:webs:example.com%3A8080:orgs:{aid_str}"))?;
    assert_eq!(ok_port.port(), Some(8080));
    for bad_port in ["08080", "+80", "80x", "0"] {
        let uri = format!("did:webs:example.com%3A{bad_port}:orgs:{aid_str}");
        assert!(matches!(
            DidWebsUri::parse(&uri),
            Err(DidWebsVerifyError::InvalidDidUri)
        ));
    }

    let l63_a = "a".repeat(63);
    let l63_b = "b".repeat(63);
    let l63_c = "c".repeat(63);
    let host_253 = format!("{l63_a}.{l63_b}.{l63_c}.{}", "d".repeat(61));
    assert_eq!(host_253.len(), 253);
    let parsed_253 = DidWebsUri::parse(&format!("did:webs:{host_253}:orgs:{aid_str}"))?;
    assert_eq!(parsed_253.host().len(), 253);

    for over_tail in [62_usize, 63_usize] {
        let over_host = format!("{l63_a}.{l63_b}.{l63_c}.{}", "d".repeat(over_tail));
        assert!(matches!(
            DidWebsUri::parse(&format!("did:webs:{over_host}:orgs:{aid_str}")),
            Err(DidWebsVerifyError::InvalidDidUri)
        ));
    }
    let label_64_host = format!("{}.com", "a".repeat(64));
    assert!(matches!(
        DidWebsUri::parse(&format!("did:webs:{label_64_host}:orgs:{aid_str}")),
        Err(DidWebsVerifyError::InvalidDidUri)
    ));
    Ok(())
}

fn assert_did_webs_host_labels_and_percent_segments(aid_str: &str) -> TestOutcome {
    for valid_host in ["my-example.com", "123.c1"] {
        assert!(DidWebsUri::parse(&format!("did:webs:{valid_host}:orgs:{aid_str}")).is_ok());
    }
    for bad_host in [
        "example..com",
        "-example.com",
        "example-.com",
        "ex_ample.com",
        "127.0.0.1",
        "example.123",
    ] {
        assert!(matches!(
            DidWebsUri::parse(&format!("did:webs:{bad_host}:orgs:{aid_str}")),
            Err(DidWebsVerifyError::InvalidDidUri)
        ));
    }

    let ok_pct = DidWebsUri::parse(&format!(
        "did:webs:example.com:org%20unit:sub%3A1:v1.0_a-b:{aid_str}"
    ))?;
    assert_eq!(
        ok_pct.path_segments(),
        &[
            String::from("org%20unit"),
            String::from("sub%3A1"),
            String::from("v1.0_a-b"),
        ]
    );
    for bad_seg in [
        "org%2Funit",
        "org%2Eunit",
        "org%5Cunit",
        "org%25unit",
        "org%00unit",
        "org%1Funit",
        "org%7Funit",
        "org%ZZunit",
        "org%2",
    ] {
        assert!(matches!(
            DidWebsUri::parse(&format!("did:webs:example.com:{bad_seg}:{aid_str}")),
            Err(DidWebsVerifyError::InvalidDidUri)
        ));
    }
    Ok(())
}

#[test]
fn mutant_did_webs_uri_authority_port_host_bounds_and_percent_segments() -> TestOutcome {
    let aid = synthetic_identifier(0xec)?;
    let aid_str = identifier_qb64(&aid);
    assert_did_webs_port_and_host_bounds(&aid_str)?;
    assert_did_webs_host_labels_and_percent_segments(&aid_str)
}

#[test]
#[cfg_attr(miri, ignore)]
fn mutant_did_webs_authorized_aliases_rejects_non_alias_schema_and_foreign_issuer() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut subject = ControlledLedger::incept_unwitnessed()?;
    let mut other_issuer = ControlledLedger::incept_unwitnessed()?;
    let aid_str = identifier_qb64(&subject.aid);
    let did_uri = DidWebsUri::parse(&format!("did:webs:auth.selo.id:did-webs:{aid_str}"))?;
    let did_str = did_uri.as_str();
    let extra_alias = "https://extra.example/a";

    let reg = subject.issue_v1_registry(0xed, None)?;
    let real_alias = AcdcBuilder::with_schema_said(
        subject.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(reg.registry_said.clone())
    .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","ids":["{did_str}"]}}"#))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let real_iss =
        subject.anchor_v1_issuance(&reg.registry_said, real_alias.said(), T_2026_10_01, None)?;

    // (a) Non-DesignatedAliases standard ACDC (`QVI`) issued by `did_uri.aid()` carrying `ids`
    let qvi_extra = format!(
        r#"{{"dt":"{T_2026_10_01}","LEI":"{SAMPLE_LEI_QVI}","ids":["{did_str}","{extra_alias}"]}}"#
    );
    let same_issuer_non_alias =
        AcdcBuilder::with_schema_said(subject.aid.clone(), parse_said(GLEIF_QVI_SCHEMA_SAID)?)
            .registry(reg.registry_said.clone())
            .targeted_attributes(subject.aid.clone(), Some(&qvi_extra))?
            .rules_json(VLEI_RULES_JSON)?
            .build()?;
    let qvi_iss = subject.anchor_v1_issuance(
        &reg.registry_said,
        same_issuer_non_alias.said(),
        T_2026_10_01,
        None,
    )?;

    // (b) Valid `DesignatedAliasesPublic` listing `[did_str, extra_alias]` issued by `other_issuer`
    let other_reg = other_issuer.issue_v1_registry(0xee, None)?;
    let foreign_alias = AcdcBuilder::with_schema_said(
        other_issuer.aid.clone(),
        parse_said(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(other_reg.registry_said.clone())
    .untargeted_attributes(&format!(
        r#"{{"dt":"{T_2026_10_01}","ids":["{did_str}","{extra_alias}"]}}"#
    ))?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;

    let vm = jwk_verification_method(
        did_str,
        &format!("#{}", subject.current.verifying.to_qb64()),
        &subject.current.verifying,
    )?;
    let doc_claiming_extra = serde_json::to_vec(&json!({
        "id": did_str,
        "verificationMethod": [vm],
        "alsoKnownAs": [did_str, extra_alias],
    }))?;

    let kel_bytes = subject.stream_bytes();
    let non_alias_frames: [&[u8]; 6] = [
        &kel_bytes,
        &reg.vcp_frame,
        &real_iss.iss_frame,
        &qvi_iss.iss_frame,
        same_issuer_non_alias.as_bytes(),
        real_alias.as_bytes(),
    ];
    assert!(matches!(
        verifier.verify_did_webs_bundle(&did_uri, &doc_claiming_extra, &non_alias_frames, None),
        Err(DidWebsVerifyError::DocumentStateMismatch)
    ));

    let foreign_issuer_frames: [&[u8]; 5] = [
        &kel_bytes,
        &reg.vcp_frame,
        &real_iss.iss_frame,
        foreign_alias.as_bytes(),
        real_alias.as_bytes(),
    ];
    assert!(matches!(
        verifier.verify_did_webs_bundle(
            &did_uri,
            &doc_claiming_extra,
            &foreign_issuer_frames,
            None
        ),
        Err(DidWebsVerifyError::DocumentStateMismatch)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn mutant_dossier_exact_reference_time_boundary() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut ev_issuer = ControlledLedger::incept_unwitnessed()?;
    let dossier_schema_said = synthetic_said(b"s4a-exact-ref-dossier")?;
    let ev_schema_said = synthetic_said(b"s4a-exact-ref-ev")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let ev_schema = SaidPinnedSchema::from_said(ev_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 2] = [&dossier_schema, &ev_schema];

    let ev = AcdcBuilder::with_schema_said(ev_issuer.aid.clone(), ev_schema_said.clone())
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_02}","claim":"exact-dt"}}"#))?
        .build()?;
    ev_issuer.append_interaction(
        vec![Seal::Digest {
            d: ev.said().clone(),
        }],
        None,
    )?;
    let edge = EdgeRule::new("ev_0", ev.said().clone())
        .with_schema(ev_schema_said)
        .with_operator(EdgeOperator::Ni2I);
    let root_dossier = AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said)
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_02}"}}"#))?
        .edges(None, std::slice::from_ref(&edge))?
        .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: root_dossier.said().clone(),
        }],
        None,
    )?;

    let curator_kel = curator.stream_bytes();
    let issuer_kel = ev_issuer.stream_bytes();
    let kels: [&[u8]; 2] = [&curator_kel, &issuer_kel];
    let pres = DossierPresentation {
        root_dossier_json: root_dossier.as_bytes(),
        evidentia_acdc_jsons: &[ev.as_bytes()],
        kel_streams: &kels,
        tel_frames: &[],
        blindable_openings: &[],
        schemas: &schemas,
        custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
        freshness_rules: &[],
        derivative: None,
    };
    let exact_out = verifier.verify_dossier(
        &pres,
        DossierHorizon::AtReferenceTime {
            reference_time: UtcTimestamp::parse(T_2026_10_02)?,
        },
    )?;
    assert!(matches!(exact_out, DossierOutcome::Valid(_)));

    let one_sec_before = verifier.verify_dossier(
        &pres,
        DossierHorizon::AtReferenceTime {
            reference_time: UtcTimestamp::parse("2026-10-01T23:59:59.000000+00:00")?,
        },
    );
    assert!(matches!(
        one_sec_before,
        Err(DossierVerifyError::TemporalViolation)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn mutant_kel_bundle_top_unanchored_delegate() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut root_a = ControlledLedger::incept_unwitnessed()?;
    let mut mid_b = ControlledLedger::incept_delegated_unwitnessed(&mut root_a)?;
    let mut leaf_c = ControlledLedger::incept_delegated_unwitnessed(&mut mid_b)?;
    let holder = ControlledLedger::incept_unwitnessed()?;
    let c_reg = leaf_c.issue_v1_registry(0xef, None)?;
    let grant = build_capability_grant_acdc(
        &leaf_c.aid,
        &c_reg.registry_said,
        &holder.aid,
        &default_escalation_caveats()?,
        None,
    )?;
    let c_iss =
        leaf_c.anchor_v1_issuance(&c_reg.registry_said, grant.said(), T_2026_10_01, None)?;

    let c_kel = leaf_c.stream_bytes();
    let b_kel = mid_b.stream_bytes();
    let holder_kel = holder.stream_bytes();
    let roots = TrustedRootSet::from_identifiers([
        root_a.aid.clone(),
        mid_b.aid.clone(),
        leaf_c.aid.clone(),
    ]);
    let unanchored_out = verifier.verify_authorization_chain(
        &AuthorizationPresentation {
            leaf_acdc_json: grant.as_bytes(),
            chain_acdc_jsons: &[],
            kel_streams: &[&c_kel, &b_kel, &holder_kel],
            tel_frames: &[&c_reg.vcp_frame, &c_iss.iss_frame],
            blindable_openings: &[],
            schemas: &[],
            trusted_roots: &roots,
            custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
        },
        1_790_000_000,
    );
    assert!(
        matches!(
            &unanchored_out,
            Err(AcdcVerifyError::MissingDelegatorAnchor { delegate }) if *delegate == mid_b.aid
        ),
        "expected top unanchored delegate mid_b ({:?}), got {unanchored_out:?}",
        mid_b.aid
    );
    Ok(())
}

fn mint_ten_capability_grant_parents(
    root: &mut ControlledLedger,
    middle_aid: &Identifier<'static>,
    tel_frames: &mut Vec<Vec<u8>>,
) -> Result<Vec<SerializedAcdc>, TestError> {
    let root_reg = root.issue_v1_registry(0xf0, None)?;
    tel_frames.push(root_reg.vcp_frame);
    let core = CaveatCore {
        allowed_ops: OpBitmask::new(0b0011),
        not_before_unix_s: 1_000,
        expires_at_unix_s: 2_000_000_000,
        remaining_delegation_depth: 2,
    };
    let mut parents = Vec::with_capacity(10);
    for idx in 0..10 {
        let p_cav = CaveatSet::new(
            AudienceScope::Any,
            ResourceScope::Unrestricted,
            CeilingSet::try_from_ceilings([NumericCeiling::from_name(
                "usd",
                200 + u64::try_from(idx)?,
            )?])?,
            core,
        );
        let parent = build_capability_grant_acdc(
            &root.aid,
            &root_reg.registry_said,
            middle_aid,
            &p_cav,
            None,
        )?;
        tel_frames.push(
            root.anchor_v1_issuance(&root_reg.registry_said, parent.said(), T_2026_10_01, None)?
                .iss_frame,
        );
        parents.push(parent);
    }
    Ok(parents)
}

fn assert_capability_grant_edge_cap_via_dossier(verifier: &Verifier) -> TestOutcome {
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut root = ControlledLedger::incept_unwitnessed()?;
    let mut middle = ControlledLedger::incept_unwitnessed()?;
    let holder = ControlledLedger::incept_unwitnessed()?;

    let dossier_schema_said = synthetic_said(b"s4a-cap-grant-edge-cap-dossier")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 1] = [&dossier_schema];
    let grant_schema = parse_said(SELO_CAPABILITY_GRANT_SCHEMA_SAID)?;

    let mut tel_frames = Vec::new();
    let parents = mint_ten_capability_grant_parents(&mut root, &middle.aid, &mut tel_frames)?;
    let mid_reg = middle.issue_v1_registry(0xf1, None)?;
    tel_frames.push(mid_reg.vcp_frame);

    let child_cav = default_escalation_caveats()?;
    for edge_count in [8_usize, 9_usize, 10_usize] {
        let edges: Vec<EdgeRule<'static>> = parents[..edge_count]
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                EdgeRule::new(format!("p_{idx}"), p.said().clone())
                    .with_schema(grant_schema.clone())
                    .with_operator(EdgeOperator::I2I)
            })
            .collect();
        let child = build_capability_grant_acdc(
            &middle.aid,
            &mid_reg.registry_said,
            &holder.aid,
            &child_cav,
            Some(&edges),
        )?;
        tel_frames.push(
            middle
                .anchor_v1_issuance(&mid_reg.registry_said, child.said(), T_2026_10_01, None)?
                .iss_frame,
        );

        let d_edge = EdgeRule::new("grant_ev", child.said().clone())
            .with_schema(grant_schema.clone())
            .with_operator(EdgeOperator::Ni2I);
        let root_dossier =
            AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said.clone())
                .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_02}"}}"#))?
                .edges(None, std::slice::from_ref(&d_edge))?
                .build()?;
        curator.append_interaction(
            vec![Seal::Digest {
                d: root_dossier.said().clone(),
            }],
            None,
        )?;

        let mut ev_refs: Vec<&[u8]> = parents[..edge_count]
            .iter()
            .map(SerializedAcdc::as_bytes)
            .collect();
        ev_refs.push(child.as_bytes());
        let kels = [
            curator.stream_bytes(),
            root.stream_bytes(),
            middle.stream_bytes(),
            holder.stream_bytes(),
        ];
        let kel_refs: Vec<&[u8]> = kels.iter().map(Vec::as_slice).collect();
        let tel_refs: Vec<&[u8]> = tel_frames.iter().map(Vec::as_slice).collect();
        let out = verifier.verify_dossier(
            &DossierPresentation {
                root_dossier_json: root_dossier.as_bytes(),
                evidentia_acdc_jsons: &ev_refs,
                kel_streams: &kel_refs,
                tel_frames: &tel_refs,
                blindable_openings: &[],
                schemas: &schemas,
                custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
                freshness_rules: &[],
                derivative: None,
            },
            DossierHorizon::CurrentHead {
                eval_time: UtcTimestamp::parse(T_2026_10_05)?,
            },
        );
        if edge_count == 8 {
            assert!(matches!(out, Ok(DossierOutcome::Valid(_))));
        } else {
            assert!(matches!(
                out,
                Err(DossierVerifyError::SchemaStructuralViolation)
            ));
        }
    }
    Ok(())
}

fn assert_legal_entity_single_edge_axis_mismatches(verifier: &Verifier) -> TestOutcome {
    let mut root = ControlledLedger::incept_unwitnessed()?;
    let mut qvi = ControlledLedger::incept_unwitnessed()?;
    let le_holder = ControlledLedger::incept_unwitnessed()?;
    let trusted_roots = TrustedRootSet::from_identifiers([root.aid.clone()]);

    let root_reg = root.issue_v1_registry(0xf2, None)?;
    let qvi_reg = qvi.issue_v1_registry(0xf3, None)?;
    let mut tel_frames = vec![root_reg.vcp_frame, qvi_reg.vcp_frame];

    let qvi_acdc = build_qvi_acdc(
        &root.aid,
        &root_reg.registry_said,
        &qvi.aid,
        SAMPLE_LEI_QVI,
        None,
    )?;
    let org_extra = format!(
        r#"{{"dt":"{T_2026_10_01}","org_slug":"acme","display_name":"Acme Corp","primary_domain":"acme.example"}}"#
    );
    let org_acdc =
        AcdcBuilder::with_schema_said(root.aid.clone(), parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?)
            .registry(root_reg.registry_said.clone())
            .targeted_attributes(qvi.aid.clone(), Some(&org_extra))?
            .build()?;
    for parent in [&qvi_acdc, &org_acdc] {
        tel_frames.push(
            root.anchor_v1_issuance(&root_reg.registry_said, parent.said(), T_2026_10_01, None)?
                .iss_frame,
        );
    }

    let le_schema = parse_said(GLEIF_LEGAL_ENTITY_SCHEMA_SAID)?;
    let qvi_schema = parse_said(GLEIF_QVI_SCHEMA_SAID)?;
    let org_schema = parse_said(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let le_extra = format!(r#"{{"dt":"{T_2026_10_01}","LEI":"{SAMPLE_LEI_ENTITY}"}}"#);

    let bad_edges = [
        EdgeRule::new("wrong", qvi_acdc.said().clone())
            .with_schema(qvi_schema.clone())
            .with_operator(EdgeOperator::I2I),
        EdgeRule::new("qvi", qvi_acdc.said().clone())
            .with_schema(qvi_schema)
            .with_operator(EdgeOperator::Ni2I),
        EdgeRule::new("qvi", org_acdc.said().clone())
            .with_schema(org_schema)
            .with_operator(EdgeOperator::I2I),
    ];
    let mut bad_leaves = Vec::with_capacity(3);
    for edge in &bad_edges {
        let leaf = AcdcBuilder::with_schema_said(qvi.aid.clone(), le_schema.clone())
            .registry(qvi_reg.registry_said.clone())
            .targeted_attributes(le_holder.aid.clone(), Some(&le_extra))?
            .edges(None, std::slice::from_ref(edge))?
            .rules_json(VLEI_RULES_JSON)?
            .build()?;
        tel_frames.push(
            qvi.anchor_v1_issuance(&qvi_reg.registry_said, leaf.said(), T_2026_10_01, None)?
                .iss_frame,
        );
        bad_leaves.push(leaf);
    }

    let kels = [
        root.stream_bytes(),
        qvi.stream_bytes(),
        le_holder.stream_bytes(),
    ];
    let kel_refs: Vec<&[u8]> = kels.iter().map(Vec::as_slice).collect();
    let tel_refs: Vec<&[u8]> = tel_frames.iter().map(Vec::as_slice).collect();
    let chains = [qvi_acdc.as_bytes(), org_acdc.as_bytes()];

    for leaf in &bad_leaves {
        let out = verifier.verify_authorization_chain(
            &AuthorizationPresentation {
                leaf_acdc_json: leaf.as_bytes(),
                chain_acdc_jsons: &chains,
                kel_streams: &kel_refs,
                tel_frames: &tel_refs,
                blindable_openings: &[],
                schemas: &[],
                trusted_roots: &trusted_roots,
                custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
            },
            1_790_000_000,
        );
        assert!(matches!(
            out,
            Err(AcdcVerifyError::SchemaStructuralViolation)
        ));
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn mutant_known_schemas_capability_grant_edge_cap_in_dossier_and_le_edge_axes() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    assert_capability_grant_edge_cap_via_dossier(&verifier)?;
    assert_legal_entity_single_edge_axis_mismatches(&verifier)?;
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn mutant_tel_ledger_v1_issued_at_and_duplicate_vs_conflicting_iss() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut ev_issuer = ControlledLedger::incept_unwitnessed()?;
    let dossier_schema_said = synthetic_said(b"s4a-tel-issued-at-dossier")?;
    let ev_schema_said = synthetic_said(b"s4a-tel-issued-at-ev")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let ev_schema = SaidPinnedSchema::from_said(ev_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 2] = [&dossier_schema, &ev_schema];

    let reg = ev_issuer.issue_v1_registry(0xf4, None)?;
    // Evidentum intentionally omits `a.dt`, so its timestamp comes solely from `standing.issued_at()`.
    let ev = AcdcBuilder::with_schema_said(ev_issuer.aid.clone(), ev_schema_said.clone())
        .registry(reg.registry_said.clone())
        .untargeted_attributes(r#"{"claim":"dated-only-by-v1-iss"}"#)?
        .build()?;
    let iss1 = ev_issuer.anchor_v1_issuance(&reg.registry_said, ev.said(), T_2026_10_05, None)?;
    let issuer_kel_single = ev_issuer.stream_bytes();

    let edge = EdgeRule::new("ev_0", ev.said().clone())
        .with_schema(ev_schema_said)
        .with_operator(EdgeOperator::Ni2I);
    let root_dossier = AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said)
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}"}}"#))?
        .edges(None, std::slice::from_ref(&edge))?
        .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: root_dossier.said().clone(),
        }],
        None,
    )?;
    let curator_kel = curator.stream_bytes();

    let kels_single: [&[u8]; 2] = [&curator_kel, &issuer_kel_single];
    let tels_single: [&[u8]; 2] = [&reg.vcp_frame, &iss1.iss_frame];
    let base_pres = DossierPresentation {
        root_dossier_json: root_dossier.as_bytes(),
        evidentia_acdc_jsons: &[ev.as_bytes()],
        kel_streams: &kels_single,
        tel_frames: &tels_single,
        blindable_openings: &[],
        schemas: &schemas,
        custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
        freshness_rules: &[],
        derivative: None,
    };

    assert!(matches!(
        verifier.verify_dossier(
            &base_pres,
            DossierHorizon::AtReferenceTime {
                reference_time: UtcTimestamp::parse(T_2026_10_02)?,
            },
        ),
        Err(DossierVerifyError::TemporalViolation)
    ));
    assert!(matches!(
        verifier.verify_dossier(
            &base_pres,
            DossierHorizon::AtReferenceTime {
                reference_time: UtcTimestamp::parse(T_2026_10_05)?,
            },
        )?,
        DossierOutcome::Valid(_)
    ));

    // Exact duplicate `iss1` frame is idempotent (`Ok`).
    let tels_dup: [&[u8]; 3] = [&reg.vcp_frame, &iss1.iss_frame, &iss1.iss_frame];
    assert!(matches!(
        verifier.verify_dossier(
            &DossierPresentation {
                tel_frames: &tels_dup,
                ..base_pres
            },
            DossierHorizon::AtReferenceTime {
                reference_time: UtcTimestamp::parse(T_2026_10_05)?,
            },
        )?,
        DossierOutcome::Valid(_)
    ));

    // Distinct conflicting `iss2` (`sn=0`, different `dt`) for the same credential fails closed.
    let iss2 = ev_issuer.anchor_v1_issuance(&reg.registry_said, ev.said(), T_2026_10_08, None)?;
    let issuer_kel_conflict = ev_issuer.stream_bytes();
    let kels_conflict: [&[u8]; 2] = [&curator_kel, &issuer_kel_conflict];
    let tels_conflict: [&[u8]; 3] = [&reg.vcp_frame, &iss1.iss_frame, &iss2.iss_frame];
    assert!(matches!(
        verifier.verify_dossier(
            &DossierPresentation {
                kel_streams: &kels_conflict,
                tel_frames: &tels_conflict,
                ..base_pres
            },
            DossierHorizon::AtReferenceTime {
                reference_time: UtcTimestamp::parse(T_2026_10_09)?,
            },
        ),
        Err(DossierVerifyError::Kel(VerifyError::CredentialRegistry(_)))
    ));
    Ok(())
}

struct ThreeStepBlindableRegistry {
    ev: SerializedAcdc,
    tels: [Vec<u8>; 4],
    disclosed_openings: [BlidAttributeBlock<'static>; 2],
}

fn mint_three_step_blindable_horizon_registry(
    issuer: &mut ControlledLedger,
    ev_schema_said: &Said<'static>,
) -> Result<ThreeStepBlindableRegistry, TestError> {
    let rip =
        BlindableRegistryInceptionBuilder::new(issuer.aid.clone(), salt_nonce(0xf5)?, T_2026_10_01)
            .build()?;
    let reg_said = rip.said().clone();
    let ev = AcdcBuilder::with_schema_said(issuer.aid.clone(), ev_schema_said.clone())
        .registry(reg_said.clone())
        .untargeted_attributes(r#"{"claim":"blindable-no-a-dt"}"#)?
        .build()?;
    let salt_matter = Salt::from_qb64("0ABibGluZHNhbHQwMDAwMDAx")?;
    let blinder = BlindingSalt::new(&salt_matter);
    let open_sn1 = blinder.blind(
        Number::new(1),
        TransactionDisclosure {
            acdc: Some(synthetic_said(b"s4a-other-unrelated-cred")?),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        None,
    )?;
    let open_sn2 = blinder.blind(
        Number::new(2),
        TransactionDisclosure {
            acdc: Some(ev.said().clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        None,
    )?;
    let opaque_sn3 = blinder.blind(
        Number::new(3),
        TransactionDisclosure {
            acdc: Some(ev.said().clone()),
            state: Some(TransactionState::new(Cow::Borrowed("revoked"))?),
        },
        None,
    )?;
    let bup1 = BlindedStateUpdateBuilder::new(
        reg_said.clone(),
        1,
        reg_said.clone(),
        T_2026_10_09,
        open_sn1.blid(DigestCode::Blake3_256)?,
    )
    .build()?;
    let bup2 = BlindedStateUpdateBuilder::new(
        reg_said.clone(),
        2,
        bup1.said().clone(),
        T_2026_10_02,
        open_sn2.blid(DigestCode::Blake3_256)?,
    )
    .build()?;
    let bup3 = BlindedStateUpdateBuilder::new(
        reg_said.clone(),
        3,
        bup2.said().clone(),
        T_2026_10_09,
        opaque_sn3.blid(DigestCode::Blake3_256)?,
    )
    .build()?;
    let anchor = issuer.append_interaction(
        vec![
            registry_event_seal(&reg_said, 0, rip.said()),
            registry_event_seal(&reg_said, 1, bup1.said()),
            registry_event_seal(&reg_said, 2, bup2.said()),
            registry_event_seal(&reg_said, 3, bup3.said()),
        ],
        None,
    )?;
    let tels = [
        issuer.sign_blindable_frame(&rip, &anchor)?,
        issuer.sign_blindable_frame(&bup1, &anchor)?,
        issuer.sign_blindable_frame(&bup2, &anchor)?,
        issuer.sign_blindable_frame(&bup3, &anchor)?,
    ];
    Ok(ThreeStepBlindableRegistry {
        ev,
        tels,
        disclosed_openings: [open_sn1, open_sn2],
    })
}

fn assert_blindable_issued_kept_past_beyond_horizon_opaque_bup(verifier: &Verifier) -> TestOutcome {
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut issuer = ControlledLedger::incept_unwitnessed()?;
    let dossier_schema_said = synthetic_said(b"s4a-blind-horizon-a-dossier")?;
    let ev_schema_said = synthetic_said(b"s4a-blind-horizon-a-ev")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let ev_schema = SaidPinnedSchema::from_said(ev_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 2] = [&dossier_schema, &ev_schema];

    let minted = mint_three_step_blindable_horizon_registry(&mut issuer, &ev_schema_said)?;
    let edge = EdgeRule::new("ev_0", minted.ev.said().clone())
        .with_schema(ev_schema_said)
        .with_operator(EdgeOperator::Ni2I);
    let root_dossier = AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said)
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_02}"}}"#))?
        .edges(None, std::slice::from_ref(&edge))?
        .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: root_dossier.said().clone(),
        }],
        None,
    )?;

    let curator_kel = curator.stream_bytes();
    let issuer_kel = issuer.stream_bytes();
    let kels: [&[u8]; 2] = [&curator_kel, &issuer_kel];
    let tel_refs: Vec<&[u8]> = minted.tels.iter().map(Vec::as_slice).collect();
    let out = verifier.verify_dossier(
        &DossierPresentation {
            root_dossier_json: root_dossier.as_bytes(),
            evidentia_acdc_jsons: &[minted.ev.as_bytes()],
            kel_streams: &kels,
            tel_frames: &tel_refs,
            blindable_openings: &minted.disclosed_openings,
            schemas: &schemas,
            custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
            freshness_rules: &[],
            derivative: None,
        },
        DossierHorizon::AtReferenceTime {
            reference_time: UtcTimestamp::parse(T_2026_10_05)?,
        },
    )?;
    assert!(matches!(out, DossierOutcome::Valid(_)));
    Ok(())
}

fn assert_blindable_revoked_settled_past_within_horizon_opaque_bup(
    verifier: &Verifier,
) -> TestOutcome {
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut issuer = ControlledLedger::incept_unwitnessed()?;
    let dossier_schema_said = synthetic_said(b"s4a-blind-horizon-b-dossier")?;
    let ev_schema_said = synthetic_said(b"s4a-blind-horizon-b-ev")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let ev_schema = SaidPinnedSchema::from_said(ev_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 2] = [&dossier_schema, &ev_schema];

    let rip =
        BlindableRegistryInceptionBuilder::new(issuer.aid.clone(), salt_nonce(0xf6)?, T_2026_10_01)
            .build()?;
    let reg_said = rip.said().clone();
    let ev = AcdcBuilder::with_schema_said(issuer.aid.clone(), ev_schema_said.clone())
        .registry(reg_said.clone())
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","claim":"settled"}}"#))?
        .build()?;

    let salt_matter = Salt::from_qb64("0ABibGluZHNhbHQwMDAwMDAx")?;
    let blinder = BlindingSalt::new(&salt_matter);
    let open_revoked_sn1 = blinder.blind(
        Number::new(1),
        TransactionDisclosure {
            acdc: Some(ev.said().clone()),
            state: Some(TransactionState::new(Cow::Borrowed("revoked"))?),
        },
        None,
    )?;
    let opaque_within_sn2 = blinder.blind(
        Number::new(2),
        TransactionDisclosure {
            acdc: Some(synthetic_said(b"s4a-opaque-sn2")?),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        None,
    )?;

    let bup1 = BlindedStateUpdateBuilder::new(
        reg_said.clone(),
        1,
        reg_said.clone(),
        T_2026_10_02,
        open_revoked_sn1.blid(DigestCode::Blake3_256)?,
    )
    .build()?;
    let bup2 = BlindedStateUpdateBuilder::new(
        reg_said.clone(),
        2,
        bup1.said().clone(),
        T_2026_10_05,
        opaque_within_sn2.blid(DigestCode::Blake3_256)?,
    )
    .build()?;
    let anchor = issuer.append_interaction(
        vec![
            registry_event_seal(&reg_said, 0, rip.said()),
            registry_event_seal(&reg_said, 1, bup1.said()),
            registry_event_seal(&reg_said, 2, bup2.said()),
        ],
        None,
    )?;
    let tels = [
        issuer.sign_blindable_frame(&rip, &anchor)?,
        issuer.sign_blindable_frame(&bup1, &anchor)?,
        issuer.sign_blindable_frame(&bup2, &anchor)?,
    ];

    let edge = EdgeRule::new("ev_0", ev.said().clone())
        .with_schema(ev_schema_said)
        .with_operator(EdgeOperator::Ni2I);
    let root_dossier = AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said)
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}"}}"#))?
        .edges(None, std::slice::from_ref(&edge))?
        .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: root_dossier.said().clone(),
        }],
        None,
    )?;

    let curator_kel = curator.stream_bytes();
    let issuer_kel = issuer.stream_bytes();
    let kels: [&[u8]; 2] = [&curator_kel, &issuer_kel];
    let tel_refs: Vec<&[u8]> = tels.iter().map(Vec::as_slice).collect();
    let openings = [open_revoked_sn1];
    let out = verifier.verify_dossier(
        &DossierPresentation {
            root_dossier_json: root_dossier.as_bytes(),
            evidentia_acdc_jsons: &[ev.as_bytes()],
            kel_streams: &kels,
            tel_frames: &tel_refs,
            blindable_openings: &openings,
            schemas: &schemas,
            custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
            freshness_rules: &[],
            derivative: None,
        },
        DossierHorizon::AtReferenceTime {
            reference_time: UtcTimestamp::parse(T_2026_10_08)?,
        },
    );
    assert!(matches!(out, Err(DossierVerifyError::RevokedAtHorizon)));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn mutant_tel_ledger_blindable_historical_standing_beyond_and_settled_opaque_bup() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    assert_blindable_issued_kept_past_beyond_horizon_opaque_bup(&verifier)?;
    assert_blindable_revoked_settled_past_within_horizon_opaque_bup(&verifier)?;
    Ok(())
}

fn assert_backed_issue_bis_arm(verifier: &Verifier) -> TestOutcome {
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut issuer = ControlledLedger::incept_unwitnessed()?;
    let dossier_schema_said = synthetic_said(b"s4a-backed-bis-dossier")?;
    let ev_schema_said = synthetic_said(b"s4a-backed-bis-ev")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let ev_schema = SaidPinnedSchema::from_said(ev_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 2] = [&dossier_schema, &ev_schema];
    let horizon = DossierHorizon::CurrentHead {
        eval_time: UtcTimestamp::parse(T_2026_10_05)?,
    };

    let simple_reg = issuer.issue_v1_registry(0xf7, None)?;
    let bis_ev = AcdcBuilder::with_schema_said(issuer.aid.clone(), ev_schema_said.clone())
        .registry(simple_reg.registry_said.clone())
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","kind":"bis"}}"#))?
        .build()?;
    let bis = BackedIssueBuilder::new(
        bis_ev.said().clone(),
        simple_reg.registry_said.clone(),
        registry_event_seal(&simple_reg.registry_said, 0, &simple_reg.registry_said),
        T_2026_10_01.to_owned(),
    )
    .build()?;
    let bis_anchor = issuer.append_interaction(
        vec![registry_event_seal(bis_ev.said(), 0, bis.said())],
        None,
    )?;
    let bis_f = v1_tel_source_frame(&bis, bis_anchor.sn, &bis_anchor.said)?;

    let bis_edge = EdgeRule::new("ev_bis", bis_ev.said().clone())
        .with_schema(ev_schema_said)
        .with_operator(EdgeOperator::Ni2I);
    let bis_dossier = AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said)
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_02}"}}"#))?
        .edges(None, std::slice::from_ref(&bis_edge))?
        .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: bis_dossier.said().clone(),
        }],
        None,
    )?;

    let curator_kel = curator.stream_bytes();
    let issuer_kel = issuer.stream_bytes();
    let kels: [&[u8]; 2] = [&curator_kel, &issuer_kel];
    let vcp_only_tels: [&[u8]; 1] = [&simple_reg.vcp_frame];
    let without_bis = verifier.verify_dossier(
        &DossierPresentation {
            root_dossier_json: bis_dossier.as_bytes(),
            evidentia_acdc_jsons: &[bis_ev.as_bytes()],
            kel_streams: &kels,
            tel_frames: &vcp_only_tels,
            blindable_openings: &[],
            schemas: &schemas,
            custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
            freshness_rules: &[],
            derivative: None,
        },
        horizon,
    )?;
    assert!(matches!(
        without_bis,
        DossierOutcome::Indeterminate(IndeterminateReason::MissingEvidence(_))
    ));

    let bis_tels: [&[u8]; 2] = [&simple_reg.vcp_frame, &bis_f];
    let bis_out = verifier.verify_dossier(
        &DossierPresentation {
            root_dossier_json: bis_dossier.as_bytes(),
            evidentia_acdc_jsons: &[bis_ev.as_bytes()],
            kel_streams: &kels,
            tel_frames: &bis_tels,
            blindable_openings: &[],
            schemas: &schemas,
            custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
            freshness_rules: &[],
            derivative: None,
        },
        horizon,
    );
    assert!(matches!(
        bis_out,
        Err(DossierVerifyError::Kel(VerifyError::CredentialRegistry(_)))
    ));
    Ok(())
}

fn assert_backed_revoke_brv_arm(verifier: &Verifier) -> TestOutcome {
    let mut curator = ControlledLedger::incept_unwitnessed()?;
    let mut issuer = ControlledLedger::incept_unwitnessed()?;
    let dossier_schema_said = synthetic_said(b"s4a-backed-brv-dossier")?;
    let ev_schema_said = synthetic_said(b"s4a-backed-brv-ev")?;
    let dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let ev_schema = SaidPinnedSchema::from_said(ev_schema_said.clone());
    let schemas: [&dyn CredentialSchema; 2] = [&dossier_schema, &ev_schema];

    let simple_reg = issuer.issue_v1_registry(0xf8, None)?;
    let brv_ev = AcdcBuilder::with_schema_said(issuer.aid.clone(), ev_schema_said.clone())
        .registry(simple_reg.registry_said.clone())
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_01}","kind":"brv"}}"#))?
        .build()?;
    let simple_iss =
        issuer.anchor_v1_issuance(&simple_reg.registry_said, brv_ev.said(), T_2026_10_01, None)?;
    let brv = BackedRevokeBuilder::new(
        brv_ev.said().clone(),
        simple_iss.iss_event.said().clone(),
        registry_event_seal(&simple_reg.registry_said, 0, &simple_reg.registry_said),
        T_2026_10_02.to_owned(),
    )
    .build()?;
    let brv_anchor = issuer.append_interaction(
        vec![registry_event_seal(brv_ev.said(), 1, brv.said())],
        None,
    )?;
    let brv_f = v1_tel_source_frame(&brv, brv_anchor.sn, &brv_anchor.said)?;

    let brv_edge = EdgeRule::new("ev_brv", brv_ev.said().clone())
        .with_schema(ev_schema_said)
        .with_operator(EdgeOperator::Ni2I);
    let brv_dossier = AcdcBuilder::with_schema_said(curator.aid.clone(), dossier_schema_said)
        .untargeted_attributes(&format!(r#"{{"dt":"{T_2026_10_02}"}}"#))?
        .edges(None, std::slice::from_ref(&brv_edge))?
        .build()?;
    curator.append_interaction(
        vec![Seal::Digest {
            d: brv_dossier.said().clone(),
        }],
        None,
    )?;

    let curator_kel = curator.stream_bytes();
    let issuer_kel = issuer.stream_bytes();
    let kels: [&[u8]; 2] = [&curator_kel, &issuer_kel];
    let brv_tels: [&[u8]; 3] = [&simple_reg.vcp_frame, &simple_iss.iss_frame, &brv_f];
    let brv_out = verifier.verify_dossier(
        &DossierPresentation {
            root_dossier_json: brv_dossier.as_bytes(),
            evidentia_acdc_jsons: &[brv_ev.as_bytes()],
            kel_streams: &kels,
            tel_frames: &brv_tels,
            blindable_openings: &[],
            schemas: &schemas,
            custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
            freshness_rules: &[],
            derivative: None,
        },
        DossierHorizon::CurrentHead {
            eval_time: UtcTimestamp::parse(T_2026_10_05)?,
        },
    );
    assert!(matches!(
        brv_out,
        Err(DossierVerifyError::Kel(VerifyError::CredentialRegistry(_)))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn mutant_tel_ledger_backed_issue_bis_and_backed_revoke_brv_arms() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    assert_backed_issue_bis_arm(&verifier)?;
    assert_backed_revoke_brv_arm(&verifier)
}
