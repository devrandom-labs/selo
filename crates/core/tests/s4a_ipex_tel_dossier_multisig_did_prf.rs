//! Wave S4-A Red-Team adversarial integration suite for `selo-core`:
//! 1. 6-verb `IpexExchangeMachine` (`/ipex/{apply,offer,agree,grant,admit,spurn}`),
//!    V1 salty-`Compact` graduated-disclosure uncompaction, bait-and-switch rejection,
//!    and deterministic crash rehydration.
//! 2. Dual-TEL staging (`stage_v1_tel_event`, `stage_blindable_tel_batch`) and `DossierBuilder`.
//! 3. `MultisigCoordinator` (`M2` weight-preserving ordering, `M3` `ondex` slot-capture guard,
//!    un-committed rotation participant admission, and dual-threshold rotation quorum).
//! 4. `derive_did_webs_artifacts` -> `Verifier::verify_did_webs_bundle` round-trip across
//!    single-sig (`Ed25519`, `P-256`, `ML-DSA-65`) and 2-of-3 multisig (`Simple` and `Weighted`)
//!    active + null-rotated deactivated KELs, plus adversarial rejections.
//! 5. `SRK1-PRF` hardware passkey recovery KDF (`select_browser_recovery_route`,
//!    `passkey_prf_input`, `PrfOutput::from_bytes` zeroization & redaction, `PrfRecoveryKit`
//!    self-describing wire round-trip, and field-by-field tamper rejections).

use std::borrow::Cow;
use std::convert::Infallible;
use std::error::Error;
use std::fmt::Write as _;

use bytes::{Bytes, BytesMut};
use cesr::Pather;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode};
use cesr::core::primitives::{Labeler, Noncer, Number, Saider, Siger};
use cesr::core::version::CesrVersion;
use cesr_stream::group::{
    BlindedStateQuadruple, BlindedStateQuadruples, BoundStateSextuple, BoundStateSextuples,
    ControllerIdxSigs,
};
use cesr_stream::version::{CesrEncode, V1};
use keri::{
    BlindableGrantEvidence, BlindableRegistryState, CredentialProfile, CredentialState,
    CredentialStatus, CredentialVerificationLimits, IpexDecisionError, IpexEvidence, IpexLimits,
    IssueePresence, RegistryState, UtcTimestamp,
};
use keri_codec::{
    BlidCommitment as _, BlindableTelMessage, Deserialize as _, EventMessage, Exn, ExnMessage,
    JsonLimits, RotationBuilder, SadCodes, SaidPinnedSchema, Serialize as _, SerializedEvent,
    TelMessage, TelSource,
};
use keri_events::acdc::{Acdc, AcdcField, SadBlock};
use keri_events::{
    BlidAttributeBlock, ConfigTrait, Digest, Identifier, InceptionEvent, InceptionFields,
    KeriEvent, KeyStateBinding, Said, Seal, SigningThreshold, TelEvent, ThresholdForm, Toad,
    TransactionDisclosure, TransactionState, VerifyingKey, Weight, WeightedThreshold,
};
use selo_core::{
    AcdcBuilder, AcdcDisclosure, BlindableRegistryInceptionBuilder, BlindableTelBatchItem,
    BlindedStateUpdateBuilder, BoundStateUpdateBuilder, BrowserRecoveryRoute, CesrFrame,
    ControllerAid, ControllerError, ControllerLedger, CustodyError, DerivedDidWebsArtifacts,
    DidServiceEndpoint, DidWebsDeriveError, DossierBuildError, DossierBuilder, EdgeOperator,
    EdgeRule, ExposeSecret, InceptionConfig, IpexExchangeMachine, IpexMachineError, IpexRoute,
    IssueBuilder, KeyAlgorithm, KeyTransferability, MAX_RECOVERY_KIT_WIRE_BYTES,
    MultisigCoSignNotice, MultisigCoordinator, MultisigError, MultisigInceptionSpec,
    MultisigParticipant, MultisigProgress, MultisigRotationSpec, NonPrfFallbackPreference,
    OutboundApplyDraft, OutboundGrantDraft, OutboundOfferDraft, PRF_RECOVERY_KIT_VERSION_V1,
    PrfAvailability, PrfOutput, PrfRecoveryKit, RecoveryCard, RecoveryError,
    RegistryInceptionBuilder, RevokeBuilder, SecretSeed, SerializedAcdc, SerializedBlindableEvent,
    Signer, SoftwareCustody, SoftwareKeyPair, StagedBlindableTelBatch, StagedDossierAnchor,
    StagedV1TelEvent, StartedIpexExchange, TryCryptoRng, TryRng, WakeClass,
    derive_did_webs_artifacts, incept, open_prf_recovery_kit, passkey_prf_input,
    pq_pre_rotation_commitment, seal_prf_recovery_kit, select_browser_recovery_route,
    stage_blindable_tel_batch, stage_v1_tel_event, validate_ipex_route_transition,
};
use selo_verify::{
    CustomSchemaPolicy, DEFAULT_CESR_FRAME_LIMITS, DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID,
    DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID, DidLifecycleStatus, DidWebsPathPolicy, DidWebsUri,
    DidWebsVerifyError, DossierHorizon, DossierOutcome, DossierPresentation,
    SELO_ORGANIZATION_SCHEMA_SAID, VerificationPolicy, VerifiedKel, Verifier,
};
use serde_json::Value;

type TestOutcome = Result<(), Box<dyn Error>>;

const DT_APPLY: &str = "2026-04-01T10:00:00.000000+00:00";
const DT_OFFER: &str = "2026-04-01T10:01:00.000000+00:00";
const DT_AGREE: &str = "2026-04-01T10:02:00.000000+00:00";
const DT_ISS: &str = "2026-04-01T10:03:00.000000+00:00";
const DT_GRANT: &str = "2026-04-01T10:04:00.000000+00:00";
const DT_ADMIT: &str = "2026-04-01T10:05:00.000000+00:00";
const DT_SPURN: &str = "2026-04-01T10:06:00.000000+00:00";
const DT_REV: &str = "2026-04-02T12:00:00.000000+00:00";

const DESIGNATED_ALIASES_PUBLIC_RULES_JSON: &str = "{\"d\":\"\",\"aliasDesignation\":{\"l\":\"The issuer of this ACDC designates the identifiers in the ids field as the only allowed namespaced aliases of the issuer's AID.\"},\"usageDisclaimer\":{\"l\":\"This attestation only asserts designated aliases of the controller of the AID, that the AID controlled namespaced alias has been designated by the controller. It does not assert that the controller of this AID has control over the infrastructure or anything else related to the namespace other than the included AID.\"},\"issuanceDisclaimer\":{\"l\":\"All information in a valid and non-revoked alias designation assertion is accurate as of the date specified.\"},\"termsOfUse\":{\"l\":\"Designated aliases of the AID must only be used in a manner consistent with the expressed intent of the AID controller.\"}}";

const DESIGNATED_ALIASES_PRIVATE_RULES_JSON: &str = "{\"d\":\"\",\"aliasDesignation\":{\"l\":\"The issuer of this ACDC designates the identifiers in the ids field as the only allowed namespaced aliases of the issuer's AID.\"},\"usageDisclaimer\":{\"l\":\"This attestation only asserts designated aliases of the controller of the AID, that the AID controlled namespaced alias has been designated by the controller. It does not assert that the controller of this AID has control over the infrastructure or anything else related to the namespace other than the included AID.\"},\"issuanceDisclaimer\":{\"l\":\"All information in a valid and non-revoked alias designation assertion is accurate as of the date specified.\"},\"privacyDisclaimer\":{\"l\":\"This assertioin has been blinded with the UUID field, making this exchange of designated aliases private. Therefore, the assertion should be used in a privacy-preserving manner and the information should not be shared with any other party.\"},\"termsOfUse\":{\"l\":\"Designated aliases of the AID must only be used in a manner consistent with the expressed intent of the AID controller.\"}}";

const ORG_ATTRIBUTES_JSON: &str = "{\"display_name\":\"Acme Verification Corp\",\"dt\":\"2026-04-01T10:00:00.000000+00:00\",\"org_slug\":\"acme-org\",\"primary_domain\":\"acme.selo.example\"}";

const MUTATED_ORG_ATTRIBUTES_JSON: &str = "{\"display_name\":\"Acme Verification Corp\",\"dt\":\"2026-04-01T10:00:00.000000+00:00\",\"org_slug\":\"acmf-org\",\"primary_domain\":\"acme.selo.example\"}";

struct DeterministicTestRng {
    seed_block: [u8; 32],
    counter: u64,
}

impl DeterministicTestRng {
    fn from_tag(tag: &[u8]) -> Self {
        Self {
            seed_block: *blake3::hash(tag).as_bytes(),
            counter: 0,
        }
    }
}

impl TryRng for DeterministicTestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let mut hasher = blake3::Hasher::new_keyed(&self.seed_block);
        hasher.update(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        let mut xof = hasher.finalize_xof();
        xof.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for DeterministicTestRng {}

const fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

const fn json_limits() -> JsonLimits {
    DEFAULT_CESR_FRAME_LIMITS.json
}

const fn ipex_limits() -> IpexLimits {
    IpexLimits {
        json: json_limits(),
        credential: CredentialVerificationLimits {
            json: json_limits(),
            max_document_bytes: 65_536,
            max_nodes: 16,
            max_chain_depth: 8,
        },
    }
}

fn seed_from_tag(domain: &[u8], index: u8) -> Result<SecretSeed, CustodyError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[index]);
    let mut raw = *hasher.finalize().as_bytes();
    SecretSeed::from_bytes(&mut raw)
}

fn salt128_nonce(tag: &[u8]) -> Result<Noncer<'static>, Box<dyn Error>> {
    let digest_bytes = *blake3::hash(tag).as_bytes();
    let noncer = MatterBuilder::new()
        .with_code(NoncerCode::Salt128)
        .with_raw(digest_bytes[..16].to_vec())?
        .build()?
        .into_static();
    Ok(noncer)
}

fn salt256_nonce(tag: &[u8]) -> Result<Noncer<'static>, Box<dyn Error>> {
    let digest_bytes = *blake3::hash(tag).as_bytes();
    let noncer = MatterBuilder::new()
        .with_code(NoncerCode::Salt256)
        .with_raw(digest_bytes.to_vec())?
        .build()?
        .into_static();
    Ok(noncer)
}

fn said_to_noncer(said: &Said<'_>) -> Result<Noncer<'static>, Box<dyn Error>> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(said.to_qb64().as_bytes())?
        .narrow::<NoncerCode>()?
        .into_static();
    Ok(matter)
}

fn parse_said_str(qb64: &str) -> Result<Said<'static>, Box<dyn Error>> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(qb64.as_bytes())?
        .narrow::<DigestCode>()?
        .into_static();
    Ok(Said::from_matter(matter))
}

fn synthetic_said(tag: &[u8]) -> Result<Said<'static>, Box<dyn Error>> {
    let saider = Saider::digest(DigestCode::Blake3_256, tag)?;
    Ok(Said::from_matter(saider))
}

fn parse_exn_said(frame: &CesrFrame) -> Result<Said<'static>, Box<dyn Error>> {
    let (msg, rest) =
        ExnMessage::parse_with_genus(frame.as_bytes(), DEFAULT_CESR_FRAME_LIMITS, CesrVersion::V1)?;
    assert_eq!(rest, b"");
    let said = msg
        .exn()
        .said()
        .ok_or("parsed ExnMessage lacked verified SAID")?;
    Ok(said.clone().into_static())
}

fn extract_event_body_json(frame: &CesrFrame) -> Result<String, Box<dyn Error>> {
    let (msg, rest) = EventMessage::parse_with_genus(
        frame.as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        CesrVersion::V1,
    )?;
    assert_eq!(rest, b"");
    Ok(core::str::from_utf8(msg.body())?.to_owned())
}

struct IssuedControllerNode {
    aid: ControllerAid,
    custody: SoftwareCustody,
    ledger: ControllerLedger,
    next_pair_copy: SoftwareKeyPair,
    event_frames: Vec<Vec<u8>>,
    kel_stream: Vec<u8>,
    kel: VerifiedKel,
}

impl IssuedControllerNode {
    fn incept_with_algorithm(algorithm: KeyAlgorithm, tag: &[u8]) -> Result<Self, Box<dyn Error>> {
        let active = SoftwareKeyPair::from_seed(algorithm, seed_from_tag(tag, 0)?)?;
        let next_for_custody = SoftwareKeyPair::from_seed(algorithm, seed_from_tag(tag, 1)?)?;
        let next_pair_copy = SoftwareKeyPair::from_seed(algorithm, seed_from_tag(tag, 1)?)?;
        let custody =
            SoftwareCustody::with_initial_keys(active, next_for_custody, seed_from_tag(tag, 2)?)?;
        let config = InceptionConfig::from_custody(&custody)?;
        let incepted = incept(&custody, &config)?;
        let icp_bytes = incepted.inception_frame.as_bytes().to_vec();
        let kel = verifier().verify_kel_stream(&icp_bytes)?;
        Ok(Self {
            aid: incepted.aid,
            custody,
            ledger: incepted.controller,
            next_pair_copy,
            event_frames: vec![icp_bytes.clone()],
            kel_stream: icp_bytes,
            kel,
        })
    }

    fn commit_interaction(&mut self, frame: &CesrFrame) -> TestOutcome {
        let raw = frame.as_bytes().to_vec();
        self.kel_stream.extend_from_slice(&raw);
        self.event_frames.push(raw);
        self.kel = verifier().verify_kel_stream(&self.kel_stream)?;
        self.ledger.observe_kel(&self.kel)?;
        Ok(())
    }

    fn identifier(&self) -> Identifier<'static> {
        self.aid.as_identifier().clone()
    }
}

struct V1CredentialFixture {
    schema_said: Said<'static>,
    pinned_schema: SaidPinnedSchema,
    compact_acdc: SerializedAcdc,
    full_acdc: SerializedAcdc,
    iss_body_json: String,
    anchor_ixn_json: String,
    registry_state: RegistryState,
    credential_state: CredentialState,
}

fn mint_v1_graduated_org_credential(
    issuer: &mut IssuedControllerNode,
    applicant: &Identifier<'static>,
    attributes_json: &str,
    nonce_tag: &[u8],
) -> Result<V1CredentialFixture, Box<dyn Error>> {
    let schema_said = parse_said_str(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let pinned_schema = SaidPinnedSchema::from_said(schema_said.clone());

    let vcp_ser = RegistryInceptionBuilder::new(issuer.identifier(), salt128_nonce(nonce_tag)?)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let vcp_tel = TelEvent::deserialize(vcp_ser.as_bytes(), json_limits())?;
    let staged_vcp =
        stage_v1_tel_event(&mut issuer.ledger, &issuer.custody, &issuer.kel, &vcp_tel)?;
    issuer.commit_interaction(&staged_vcp.anchored_interaction.interaction_frame)?;
    let registry_state =
        verifier().incept_credential_registry(staged_vcp.tel_frame.as_bytes(), &issuer.kel)?;

    let mut top_tag = nonce_tag.to_vec();
    top_tag.extend_from_slice(b"-top");
    let mut sub_tag = nonce_tag.to_vec();
    sub_tag.extend_from_slice(b"-sub");
    let top_nonce = salt128_nonce(&top_tag)?;
    let sub_nonce = salt128_nonce(&sub_tag)?;

    let compact_acdc = AcdcBuilder::with_schema_said(issuer.identifier(), schema_said.clone())
        .nonce(top_nonce.clone())
        .subject_nonce(sub_nonce.clone())
        .registry(vcp_ser.said().clone())
        .targeted_attributes(applicant.clone(), Some(attributes_json))?
        .disclosure(AcdcDisclosure::Compact)
        .build()?;
    let full_acdc = AcdcBuilder::with_schema_said(issuer.identifier(), schema_said.clone())
        .nonce(top_nonce)
        .subject_nonce(sub_nonce)
        .registry(vcp_ser.said().clone())
        .targeted_attributes(applicant.clone(), Some(attributes_json))?
        .disclosure(AcdcDisclosure::Full)
        .build()?;

    let iss_ser =
        IssueBuilder::new(full_acdc.said().clone(), vcp_ser.said().clone(), DT_ISS).build()?;
    let iss_tel = TelEvent::deserialize(iss_ser.as_bytes(), json_limits())?;
    let staged_iss =
        stage_v1_tel_event(&mut issuer.ledger, &issuer.custody, &issuer.kel, &iss_tel)?;
    issuer.commit_interaction(&staged_iss.anchored_interaction.interaction_frame)?;
    let credential_state = verifier().issue_credential(
        &registry_state,
        staged_iss.tel_frame.as_bytes(),
        &issuer.kel,
    )?;

    Ok(V1CredentialFixture {
        schema_said,
        pinned_schema,
        compact_acdc,
        full_acdc,
        iss_body_json: core::str::from_utf8(iss_ser.as_bytes())?.to_owned(),
        anchor_ixn_json: extract_event_body_json(
            &staged_iss.anchored_interaction.interaction_frame,
        )?,
        registry_state,
        credential_state,
    })
}

struct ExpectedIpexSnapshot<'a> {
    root: &'a Said<'static>,
    latest: &'a Said<'static>,
    route: IpexRoute,
    applicant: &'a Identifier<'static>,
    issuer: &'a Identifier<'static>,
    schema: &'a Said<'static>,
    offered_credential: Option<&'a Said<'static>>,
    last_sender: &'a Identifier<'static>,
}

fn assert_machine_getters(machine: &IpexExchangeMachine, expected: &ExpectedIpexSnapshot<'_>) {
    assert_eq!(machine.root(), expected.root);
    assert_eq!(machine.latest(), expected.latest);
    assert_eq!(machine.route(), expected.route);
    assert_eq!(machine.applicant(), expected.applicant);
    assert_eq!(machine.issuer(), expected.issuer);
}

fn assert_machine_participants_and_offer(
    machine: &IpexExchangeMachine,
    expected: &ExpectedIpexSnapshot<'_>,
) {
    assert_eq!(machine.schema(), expected.schema);
    assert_eq!(machine.offered_credential(), expected.offered_credential);
    assert_eq!(machine.last_sender(), expected.last_sender);
    assert_eq!(machine.conversation().route(), expected.route);
}

fn assert_ipex_pair_matches(
    applicant_machine: &IpexExchangeMachine,
    issuer_machine: &IpexExchangeMachine,
    expected: &ExpectedIpexSnapshot<'_>,
) {
    assert_machine_getters(applicant_machine, expected);
    assert_machine_participants_and_offer(applicant_machine, expected);
    assert_machine_getters(issuer_machine, expected);
    assert_machine_participants_and_offer(issuer_machine, expected);
    assert_eq!(applicant_machine, issuer_machine);
}

fn assert_ipex_closed_error(err: &IpexMachineError) {
    assert!(
        matches!(
            err,
            IpexMachineError::Closed | IpexMachineError::Decision(IpexDecisionError::Closed)
        ),
        "expected Closed after Admit/Spurn, got {err:?}"
    );
}

// ============================================================================
// 1. 6-Verb `IpexExchangeMachine` + Salty-Compact Uncompaction + Rehydration
// ============================================================================

#[test]
fn ipex_route_transition_table_enforces_openers_alternation_and_terminal_states() {
    assert!(validate_ipex_route_transition(None, IpexRoute::Apply).is_ok());
    assert!(validate_ipex_route_transition(None, IpexRoute::Offer).is_ok());
    assert!(validate_ipex_route_transition(None, IpexRoute::Grant).is_ok());
    assert!(matches!(
        validate_ipex_route_transition(None, IpexRoute::Agree),
        Err(IpexMachineError::InvalidTransition)
    ));
    assert!(matches!(
        validate_ipex_route_transition(None, IpexRoute::Admit),
        Err(IpexMachineError::InvalidTransition)
    ));
    verify_followup_route_transitions();
}

fn verify_followup_route_transitions() {
    assert!(validate_ipex_route_transition(Some(IpexRoute::Apply), IpexRoute::Offer).is_ok());
    assert!(validate_ipex_route_transition(Some(IpexRoute::Apply), IpexRoute::Spurn).is_ok());
    assert!(validate_ipex_route_transition(Some(IpexRoute::Offer), IpexRoute::Agree).is_ok());
    assert!(validate_ipex_route_transition(Some(IpexRoute::Agree), IpexRoute::Grant).is_ok());
    assert!(validate_ipex_route_transition(Some(IpexRoute::Grant), IpexRoute::Admit).is_ok());
    verify_terminal_and_illegal_route_transitions();
}

fn verify_terminal_and_illegal_route_transitions() {
    assert!(matches!(
        validate_ipex_route_transition(Some(IpexRoute::Apply), IpexRoute::Grant),
        Err(IpexMachineError::InvalidTransition)
    ));
    assert!(matches!(
        validate_ipex_route_transition(Some(IpexRoute::Offer), IpexRoute::Grant),
        Err(IpexMachineError::InvalidTransition)
    ));
    assert!(matches!(
        validate_ipex_route_transition(Some(IpexRoute::Admit), IpexRoute::Spurn),
        Err(IpexMachineError::Closed | IpexMachineError::InvalidTransition)
    ));
    assert!(matches!(
        validate_ipex_route_transition(Some(IpexRoute::Spurn), IpexRoute::Offer),
        Err(IpexMachineError::Closed | IpexMachineError::InvalidTransition)
    ));
}

#[test]
#[cfg_attr(miri, ignore)]
fn ipex_negotiated_graduated_disclosure_five_step_flow_and_crash_rehydration() -> TestOutcome {
    let applicant = IssuedControllerNode::incept_with_algorithm(
        KeyAlgorithm::Ed25519,
        b"ipex-5step-applicant",
    )?;
    let mut issuer =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"ipex-5step-issuer")?;
    let applicant_id = applicant.identifier();
    let issuer_id = issuer.identifier();
    let cred = mint_v1_graduated_org_credential(
        &mut issuer,
        &applicant_id,
        ORG_ATTRIBUTES_JSON,
        b"ipex-5step-cred",
    )?;
    assert_ne!(cred.compact_acdc.said(), cred.full_acdc.said());

    let profile = CredentialProfile::standard();
    let StartedIpexExchange {
        machine: mut applicant_machine,
        frame: apply_frame,
    } = IpexExchangeMachine::start_apply(
        &OutboundApplyDraft {
            sender: &applicant_id,
            recipient: &issuer_id,
            schema_said: &cred.schema_said,
            attributes_json: "{\"org_slug\":\"acme-org\"}",
            message: "requesting organization credential",
            datetime: DT_APPLY,
        },
        &applicant.custody,
        &applicant.kel.state(),
        &profile,
        json_limits(),
    )?;
    let mut issuer_machine = IpexExchangeMachine::accept_apply(
        &apply_frame,
        &applicant.kel.state(),
        &profile,
        json_limits(),
    )?;
    let apply_said = parse_exn_said(&apply_frame)?;
    assert_ipex_pair_matches(
        &applicant_machine,
        &issuer_machine,
        &ExpectedIpexSnapshot {
            root: &apply_said,
            latest: &apply_said,
            route: IpexRoute::Apply,
            applicant: &applicant_id,
            issuer: &issuer_id,
            schema: &cred.schema_said,
            offered_credential: None,
            last_sender: &applicant_id,
        },
    );

    run_negotiated_offer_through_admit_and_rehydrate(
        &applicant,
        &issuer,
        &cred,
        &mut applicant_machine,
        &mut issuer_machine,
        apply_frame,
        &apply_said,
    )
}

fn run_negotiated_offer_through_admit_and_rehydrate(
    applicant: &IssuedControllerNode,
    issuer: &IssuedControllerNode,
    cred: &V1CredentialFixture,
    applicant_machine: &mut IpexExchangeMachine,
    issuer_machine: &mut IpexExchangeMachine,
    apply_frame: CesrFrame,
    apply_said: &Said<'static>,
) -> TestOutcome {
    let applicant_id = applicant.identifier();
    let issuer_id = issuer.identifier();
    let applicant_state = applicant.kel.state();
    let issuer_state = issuer.kel.state();

    let offer_evidence = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_state),
        anchor_state: None,
        chain: &[],
    };
    let offer_frame = issuer_machine.send_offer(
        &OutboundOfferDraft {
            issuer: &issuer_id,
            intended_holder: &applicant_id,
            acdc_json: core::str::from_utf8(cred.compact_acdc.as_bytes())?,
            message: "salty compact offer",
            datetime: DT_OFFER,
        },
        &issuer.custody,
        &offer_evidence,
        ipex_limits(),
    )?;
    applicant_machine.ingest_inbound(&offer_frame, &offer_evidence, None, ipex_limits())?;
    let offer_said = parse_exn_said(&offer_frame)?;
    assert_ipex_pair_matches(
        applicant_machine,
        issuer_machine,
        &ExpectedIpexSnapshot {
            root: apply_said,
            latest: &offer_said,
            route: IpexRoute::Offer,
            applicant: &applicant_id,
            issuer: &issuer_id,
            schema: &cred.schema_said,
            offered_credential: Some(cred.compact_acdc.said()),
            last_sender: &issuer_id,
        },
    );

    let agree_frame = applicant_machine.send_agree(
        &applicant_id,
        "agreed to compact offer",
        DT_AGREE,
        &applicant.custody,
        &applicant_state,
        ipex_limits(),
    )?;
    let applicant_sender_ev = IpexEvidence::sender(&applicant_state);
    issuer_machine.ingest_inbound(&agree_frame, &applicant_sender_ev, None, ipex_limits())?;
    let agree_said = parse_exn_said(&agree_frame)?;
    assert_ipex_pair_matches(
        applicant_machine,
        issuer_machine,
        &ExpectedIpexSnapshot {
            root: apply_said,
            latest: &agree_said,
            route: IpexRoute::Agree,
            applicant: &applicant_id,
            issuer: &issuer_id,
            schema: &cred.schema_said,
            offered_credential: Some(cred.compact_acdc.said()),
            last_sender: &applicant_id,
        },
    );

    finish_negotiated_grant_admit_and_rehydrate(
        applicant,
        issuer,
        cred,
        applicant_machine,
        issuer_machine,
        [apply_frame, offer_frame, agree_frame],
        apply_said,
    )
}

fn finish_negotiated_grant_admit_and_rehydrate(
    applicant: &IssuedControllerNode,
    issuer: &IssuedControllerNode,
    cred: &V1CredentialFixture,
    applicant_machine: &mut IpexExchangeMachine,
    issuer_machine: &mut IpexExchangeMachine,
    first_three_frames: [CesrFrame; 3],
    apply_said: &Said<'static>,
) -> TestOutcome {
    let applicant_id = applicant.identifier();
    let issuer_id = issuer.identifier();
    let applicant_state = applicant.kel.state();
    let issuer_state = issuer.kel.state();

    let grant_evidence = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: Some(&cred.registry_state),
        credential_state: Some(&cred.credential_state),
        issuer_state: Some(&issuer_state),
        anchor_state: Some(&issuer_state),
        chain: &[],
    };
    let grant_frame = issuer_machine.send_grant(
        &OutboundGrantDraft {
            issuer: &issuer_id,
            recipient: &applicant_id,
            acdc_json: core::str::from_utf8(cred.full_acdc.as_bytes())?,
            v1_iss_json: Some(&cred.iss_body_json),
            blindable_iss_json: None,
            anchor_kel_event_json: Some(&cred.anchor_ixn_json),
            message: "full credential uncompaction grant",
            datetime: DT_GRANT,
        },
        &issuer.custody,
        &grant_evidence,
        None,
        ipex_limits(),
    )?;
    applicant_machine.ingest_inbound(&grant_frame, &grant_evidence, None, ipex_limits())?;
    let grant_said = parse_exn_said(&grant_frame)?;
    assert_ipex_pair_matches(
        applicant_machine,
        issuer_machine,
        &ExpectedIpexSnapshot {
            root: apply_said,
            latest: &grant_said,
            route: IpexRoute::Grant,
            applicant: &applicant_id,
            issuer: &issuer_id,
            schema: &cred.schema_said,
            offered_credential: Some(cred.compact_acdc.said()),
            last_sender: &issuer_id,
        },
    );

    let admit_frame = applicant_machine.send_admit(
        &applicant_id,
        "admitting verified grant",
        DT_ADMIT,
        &applicant.custody,
        &applicant_state,
        ipex_limits(),
    )?;
    let applicant_sender_ev = IpexEvidence::sender(&applicant_state);
    issuer_machine.ingest_inbound(&admit_frame, &applicant_sender_ev, None, ipex_limits())?;
    let admit_said = parse_exn_said(&admit_frame)?;
    assert_ipex_pair_matches(
        applicant_machine,
        issuer_machine,
        &ExpectedIpexSnapshot {
            root: apply_said,
            latest: &admit_said,
            route: IpexRoute::Admit,
            applicant: &applicant_id,
            issuer: &issuer_id,
            schema: &cred.schema_said,
            offered_credential: Some(cred.compact_acdc.said()),
            last_sender: &applicant_id,
        },
    );

    verify_closed_after_admit_and_rehydrate(
        applicant,
        issuer,
        cred,
        applicant_machine,
        issuer_machine,
        first_three_frames,
        [grant_frame, admit_frame],
    )
}

fn verify_closed_after_admit_and_rehydrate(
    applicant: &IssuedControllerNode,
    issuer: &IssuedControllerNode,
    cred: &V1CredentialFixture,
    applicant_machine: &mut IpexExchangeMachine,
    issuer_machine: &mut IpexExchangeMachine,
    first_three: [CesrFrame; 3],
    last_two: [CesrFrame; 2],
) -> TestOutcome {
    let applicant_state = applicant.kel.state();
    let issuer_state = issuer.kel.state();
    let issuer_id = issuer.identifier();

    assert!(applicant_machine.conversation().is_terminal());
    let Err(err) = issuer_machine.send_spurn(
        &issuer_id,
        "late spurn after admit",
        DT_SPURN,
        &issuer.custody,
        &issuer_state,
        ipex_limits(),
    ) else {
        return Err("send_spurn after Admit unexpectedly succeeded".into());
    };
    assert_ipex_closed_error(&err);

    let offer_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_state),
        anchor_state: None,
        chain: &[],
    };
    let grant_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: Some(&cred.registry_state),
        credential_state: Some(&cred.credential_state),
        issuer_state: Some(&issuer_state),
        anchor_state: Some(&issuer_state),
        chain: &[],
    };
    let [f0, f1, f2] = first_three;
    let [f3, f4] = last_two;
    let all_frames = [f0, f1, f2, f3, f4];
    let step_evidences = [
        IpexEvidence::sender(&applicant_state),
        offer_ev,
        IpexEvidence::sender(&applicant_state),
        grant_ev,
        IpexEvidence::sender(&applicant_state),
    ];
    let step_blindables = [None, None, None, None, None];
    let rehydrated = IpexExchangeMachine::rehydrate_from_frames(
        &all_frames,
        None,
        &step_evidences,
        &step_blindables,
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    assert_eq!(&rehydrated, applicant_machine);
    assert_eq!(&rehydrated, issuer_machine);
    Ok(())
}

fn sign_manual_v1_grant_frame(
    issuer: &IssuedControllerNode,
    recipient: &Identifier<'static>,
    prior_said: &Said<'static>,
    acdc_json: &str,
    iss_json: &str,
    anc_json: &str,
) -> Result<CesrFrame, Box<dyn Error>> {
    let acdc_block = SadBlock::verbatim(Cow::Borrowed(acdc_json));
    let iss_block = SadBlock::verbatim(Cow::Borrowed(iss_json));
    let anc_block = SadBlock::verbatim(Cow::Borrowed(anc_json));
    let exn = Exn::ipex_grant(
        &issuer.identifier(),
        DT_GRANT,
        "bait-and-switch full reveal",
        recipient,
        &acdc_block,
        Some(&iss_block),
        Some(&anc_block),
        Some(prior_said),
        json_limits(),
    )?;
    let serialized_exn = exn.serialize()?;

    let outer_sig = issuer
        .custody
        .sign_indexed(serialized_exn.as_bytes(), 0, Some(0))?;
    let outer_sigs = ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&outer_sig))?;

    let acdc_sig = issuer
        .custody
        .sign_indexed(acdc_json.as_bytes(), 0, Some(0))?;
    let mut acdc_mat = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(
        &ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&acdc_sig))?,
        &mut acdc_mat,
    )?;

    let iss_sig = issuer
        .custody
        .sign_indexed(iss_json.as_bytes(), 0, Some(0))?;
    let mut iss_mat = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(
        &ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&iss_sig))?,
        &mut iss_mat,
    )?;

    let acdc_path = Pather::from_parts(&["e", "acdc"])?;
    let iss_path = Pather::from_parts(&["e", "iss"])?;
    let framed = serialized_exn.frame_v1_with_pathed(
        &outer_sigs,
        &[(&acdc_path, &acdc_mat), (&iss_path, &iss_mat)],
    )?;
    Ok(CesrFrame::new(Bytes::from(framed))?)
}

#[test]
#[cfg_attr(miri, ignore)]
fn ipex_bait_and_switch_mutated_grant_attribute_fails_closed_at_agree() -> TestOutcome {
    let applicant =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"ipex-bait-applicant")?;
    let mut issuer =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"ipex-bait-issuer")?;
    let applicant_id = applicant.identifier();
    let issuer_id = issuer.identifier();

    let honest_cred = mint_v1_graduated_org_credential(
        &mut issuer,
        &applicant_id,
        ORG_ATTRIBUTES_JSON,
        b"ipex-bait-shared-nonce",
    )?;
    // Mint a second fully anchored V1 TEL credential using the EXACT same nonces
    // (`b"ipex-bait-shared-nonce"`) and 1 mutated attribute character (`"acmf-org"`).
    let mutated_cred = mint_v1_graduated_org_credential(
        &mut issuer,
        &applicant_id,
        MUTATED_ORG_ATTRIBUTES_JSON,
        b"ipex-bait-shared-nonce",
    )?;

    let profile = CredentialProfile::standard();
    let StartedIpexExchange {
        machine: mut applicant_machine,
        frame: apply_frame,
    } = IpexExchangeMachine::start_apply(
        &OutboundApplyDraft {
            sender: &applicant_id,
            recipient: &issuer_id,
            schema_said: &honest_cred.schema_said,
            attributes_json: "{\"org_slug\":\"acme-org\"}",
            message: "apply before bait-and-switch",
            datetime: DT_APPLY,
        },
        &applicant.custody,
        &applicant.kel.state(),
        &profile,
        json_limits(),
    )?;
    let mut issuer_machine = IpexExchangeMachine::accept_apply(
        &apply_frame,
        &applicant.kel.state(),
        &profile,
        json_limits(),
    )?;

    assert_bait_and_switch_rejected_at_agree(
        &applicant,
        &issuer,
        &honest_cred,
        &mutated_cred,
        &mut applicant_machine,
        &mut issuer_machine,
    )
}

fn assert_bait_and_switch_rejected_at_agree(
    applicant: &IssuedControllerNode,
    issuer: &IssuedControllerNode,
    honest_cred: &V1CredentialFixture,
    mutated_cred: &V1CredentialFixture,
    applicant_machine: &mut IpexExchangeMachine,
    issuer_machine: &mut IpexExchangeMachine,
) -> TestOutcome {
    let applicant_id = applicant.identifier();
    let issuer_id = issuer.identifier();
    let applicant_state = applicant.kel.state();
    let issuer_state = issuer.kel.state();

    let offer_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&honest_cred.pinned_schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_state),
        anchor_state: None,
        chain: &[],
    };
    let offer_frame = issuer_machine.send_offer(
        &OutboundOfferDraft {
            issuer: &issuer_id,
            intended_holder: &applicant_id,
            acdc_json: core::str::from_utf8(honest_cred.compact_acdc.as_bytes())?,
            message: "compact offer committing to acme-org",
            datetime: DT_OFFER,
        },
        &issuer.custody,
        &offer_ev,
        ipex_limits(),
    )?;
    applicant_machine.ingest_inbound(&offer_frame, &offer_ev, None, ipex_limits())?;

    let agree_frame = applicant_machine.send_agree(
        &applicant_id,
        "agree to acme-org offer",
        DT_AGREE,
        &applicant.custody,
        &applicant_state,
        ipex_limits(),
    )?;
    let agree_said = parse_exn_said(&agree_frame)?;
    issuer_machine.ingest_inbound(
        &agree_frame,
        &IpexEvidence::sender(&applicant_state),
        None,
        ipex_limits(),
    )?;

    verify_mutated_grant_rejected_on_both_sides(
        issuer,
        &applicant_id,
        mutated_cred,
        applicant_machine,
        issuer_machine,
        &agree_said,
    )
}

fn verify_mutated_grant_rejected_on_both_sides(
    issuer: &IssuedControllerNode,
    applicant_id: &Identifier<'static>,
    mutated_cred: &V1CredentialFixture,
    applicant_machine: &mut IpexExchangeMachine,
    issuer_machine: &mut IpexExchangeMachine,
    agree_said: &Said<'static>,
) -> TestOutcome {
    let issuer_id = issuer.identifier();
    let issuer_state = issuer.kel.state();
    let mutated_acdc_json = core::str::from_utf8(mutated_cred.full_acdc.as_bytes())?;
    let mutated_grant_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&mutated_cred.pinned_schema),
        registry: Some(&mutated_cred.registry_state),
        credential_state: Some(&mutated_cred.credential_state),
        issuer_state: Some(&issuer_state),
        anchor_state: Some(&issuer_state),
        chain: &[],
    };

    let outbound_attempt = issuer_machine.send_grant(
        &OutboundGrantDraft {
            issuer: &issuer_id,
            recipient: applicant_id,
            acdc_json: mutated_acdc_json,
            v1_iss_json: Some(&mutated_cred.iss_body_json),
            blindable_iss_json: None,
            anchor_kel_event_json: Some(&mutated_cred.anchor_ixn_json),
            message: "mutated grant attempt",
            datetime: DT_GRANT,
        },
        &issuer.custody,
        &mutated_grant_ev,
        None,
        ipex_limits(),
    );
    assert!(matches!(
        outbound_attempt,
        Err(IpexMachineError::Decision(
            IpexDecisionError::WrongCredential
        ))
    ));
    assert_eq!(issuer_machine.route(), IpexRoute::Agree);

    let forged_grant_frame = sign_manual_v1_grant_frame(
        issuer,
        applicant_id,
        agree_said,
        mutated_acdc_json,
        &mutated_cred.iss_body_json,
        &mutated_cred.anchor_ixn_json,
    )?;
    let inbound_attempt = applicant_machine.ingest_inbound(
        &forged_grant_frame,
        &mutated_grant_ev,
        None,
        ipex_limits(),
    );
    assert!(matches!(
        inbound_attempt,
        Err(IpexMachineError::Decision(
            IpexDecisionError::WrongCredential
        ))
    ));
    assert_eq!(applicant_machine.route(), IpexRoute::Agree);
    assert_eq!(applicant_machine.latest(), agree_said);
    Ok(())
}

struct BlindableGrantFixture {
    pinned_schema: SaidPinnedSchema,
    full_acdc: SerializedAcdc,
    bup_body_json: String,
    anchor_ixn_json: String,
    blindable_state: BlindableRegistryState,
    revealed_block: BlidAttributeBlock<'static>,
}

fn mint_blindable_org_credential(
    issuer: &mut IssuedControllerNode,
    recipient: &Identifier<'static>,
    tag: &[u8],
) -> Result<BlindableGrantFixture, Box<dyn Error>> {
    let schema_said = parse_said_str(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let pinned_schema = SaidPinnedSchema::from_said(schema_said.clone());

    let rip =
        BlindableRegistryInceptionBuilder::new(issuer.identifier(), salt128_nonce(tag)?, DT_ISS)
            .build()?;
    let full_acdc = AcdcBuilder::with_schema_said(issuer.identifier(), schema_said)
        .nonce(salt128_nonce(b"blindable-grant-top-nonce")?)
        .subject_nonce(salt128_nonce(b"blindable-grant-sub-nonce")?)
        .registry(rip.said().clone())
        .targeted_attributes(recipient.clone(), Some(ORG_ATTRIBUTES_JSON))?
        .disclosure(AcdcDisclosure::Full)
        .build()?;

    let revealed_block = BlidAttributeBlock {
        uuid: salt256_nonce(b"blindable-grant-bup-uuid")?,
        disclosure: TransactionDisclosure {
            acdc: Some(full_acdc.said().clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        binding: None,
    };
    let blid = revealed_block.blid(DigestCode::Blake3_256)?;
    let bup =
        BlindedStateUpdateBuilder::new(rip.said().clone(), 1, rip.said().clone(), DT_ISS, blid)
            .build()?;

    let batch = [
        BlindableTelBatchItem {
            event: &rip,
            blinded: None,
            bound: None,
        },
        BlindableTelBatchItem {
            event: &bup,
            blinded: None,
            bound: None,
        },
    ];
    let staged =
        stage_blindable_tel_batch(&mut issuer.ledger, &issuer.custody, &issuer.kel, &batch)?;
    issuer.commit_interaction(&staged.anchored_interaction.interaction_frame)?;
    let reg0 = verifier().incept_blindable_registry(rip.as_bytes(), &issuer.kel)?;
    let blindable_state =
        verifier().advance_blindable_registry(&reg0, bup.as_bytes(), &issuer.kel)?;

    Ok(BlindableGrantFixture {
        pinned_schema,
        full_acdc,
        bup_body_json: core::str::from_utf8(bup.as_bytes())?.to_owned(),
        anchor_ixn_json: extract_event_body_json(&staged.anchored_interaction.interaction_frame)?,
        blindable_state,
        revealed_block,
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn ipex_direct_offer_and_direct_blindable_grant_openers_and_rehydration() -> TestOutcome {
    verify_direct_offer_to_admit_flow()?;
    verify_direct_blindable_grant_to_admit_flow()?;
    Ok(())
}

fn verify_direct_offer_to_admit_flow() -> TestOutcome {
    let holder =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"direct-offer-holder")?;
    let mut issuer =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"direct-offer-issuer")?;
    let holder_id = holder.identifier();
    let issuer_id = issuer.identifier();
    let cred = mint_v1_graduated_org_credential(
        &mut issuer,
        &holder_id,
        ORG_ATTRIBUTES_JSON,
        b"direct-offer-cred",
    )?;
    let issuer_state = issuer.kel.state();
    let holder_state = holder.kel.state();

    let offer_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_state),
        anchor_state: None,
        chain: &[],
    };
    let StartedIpexExchange {
        machine: mut issuer_machine,
        frame: offer_frame,
    } = IpexExchangeMachine::start_direct_offer(
        &OutboundOfferDraft {
            issuer: &issuer_id,
            intended_holder: &holder_id,
            acdc_json: core::str::from_utf8(cred.compact_acdc.as_bytes())?,
            message: "direct compact offer",
            datetime: DT_OFFER,
        },
        &issuer.custody,
        &offer_ev,
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    let mut holder_machine = IpexExchangeMachine::accept_direct_opener(
        &offer_frame,
        &holder_id,
        &offer_ev,
        None,
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    assert_eq!(holder_machine.route(), IpexRoute::Offer);

    complete_direct_offer_agree_grant_admit(
        &holder,
        &issuer,
        &cred,
        &mut holder_machine,
        &mut issuer_machine,
        offer_frame,
        &holder_state,
    )
}

fn complete_direct_offer_agree_grant_admit<'a>(
    holder: &IssuedControllerNode,
    issuer: &'a IssuedControllerNode,
    cred: &V1CredentialFixture,
    holder_machine: &mut IpexExchangeMachine,
    issuer_machine: &mut IpexExchangeMachine,
    offer_frame: CesrFrame,
    holder_state: &keri::KeyState<'a>,
) -> TestOutcome {
    let holder_id = holder.identifier();
    let issuer_id = issuer.identifier();
    let issuer_state = issuer.kel.state();

    let agree_frame = holder_machine.send_agree(
        &holder_id,
        "agree direct offer",
        DT_AGREE,
        &holder.custody,
        holder_state,
        ipex_limits(),
    )?;
    issuer_machine.ingest_inbound(
        &agree_frame,
        &IpexEvidence::sender(holder_state),
        None,
        ipex_limits(),
    )?;

    let grant_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: Some(&cred.registry_state),
        credential_state: Some(&cred.credential_state),
        issuer_state: Some(&issuer_state),
        anchor_state: Some(&issuer_state),
        chain: &[],
    };
    let grant_frame = issuer_machine.send_grant(
        &OutboundGrantDraft {
            issuer: &issuer_id,
            recipient: &holder_id,
            acdc_json: core::str::from_utf8(cred.full_acdc.as_bytes())?,
            v1_iss_json: Some(&cred.iss_body_json),
            blindable_iss_json: None,
            anchor_kel_event_json: Some(&cred.anchor_ixn_json),
            message: "grant after direct offer",
            datetime: DT_GRANT,
        },
        &issuer.custody,
        &grant_ev,
        None,
        ipex_limits(),
    )?;
    holder_machine.ingest_inbound(&grant_frame, &grant_ev, None, ipex_limits())?;

    let admit_frame = holder_machine.send_admit(
        &holder_id,
        "admit after direct offer",
        DT_ADMIT,
        &holder.custody,
        holder_state,
        ipex_limits(),
    )?;
    issuer_machine.ingest_inbound(
        &admit_frame,
        &IpexEvidence::sender(holder_state),
        None,
        ipex_limits(),
    )?;
    assert_eq!(issuer_machine.route(), IpexRoute::Admit);

    let offer_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_state),
        anchor_state: None,
        chain: &[],
    };
    let rehydrated = IpexExchangeMachine::rehydrate_from_frames(
        &[offer_frame, agree_frame, grant_frame, admit_frame],
        Some(&holder_id),
        &[
            offer_ev,
            IpexEvidence::sender(holder_state),
            grant_ev,
            IpexEvidence::sender(holder_state),
        ],
        &[None, None, None, None],
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    assert_eq!(&rehydrated, issuer_machine);
    Ok(())
}

fn verify_direct_blindable_grant_to_admit_flow() -> TestOutcome {
    let holder =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"direct-blind-holder")?;
    let mut issuer =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"direct-blind-issuer")?;
    let holder_id = holder.identifier();
    let issuer_id = issuer.identifier();
    let blind = mint_blindable_org_credential(&mut issuer, &holder_id, b"direct-blind-rip")?;
    let issuer_state = issuer.kel.state();
    let holder_state = holder.kel.state();

    let grant_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&blind.pinned_schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_state),
        anchor_state: Some(&issuer_state),
        chain: &[],
    };
    let blind_ev = BlindableGrantEvidence {
        registry: &blind.blindable_state,
        revealed_block: Some(&blind.revealed_block),
    };
    let StartedIpexExchange {
        machine: mut issuer_machine,
        frame: grant_frame,
    } = IpexExchangeMachine::start_direct_grant(
        &OutboundGrantDraft {
            issuer: &issuer_id,
            recipient: &holder_id,
            acdc_json: core::str::from_utf8(blind.full_acdc.as_bytes())?,
            v1_iss_json: None,
            blindable_iss_json: Some(&blind.bup_body_json),
            anchor_kel_event_json: Some(&blind.anchor_ixn_json),
            message: "direct blindable grant",
            datetime: DT_GRANT,
        },
        &issuer.custody,
        &grant_ev,
        Some(blind_ev),
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    let mut holder_machine = IpexExchangeMachine::accept_direct_opener(
        &grant_frame,
        &holder_id,
        &grant_ev,
        Some(blind_ev),
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    assert_eq!(holder_machine.route(), IpexRoute::Grant);
    assert_eq!(
        holder_machine.offered_credential(),
        Some(blind.full_acdc.said())
    );

    let admit_frame = holder_machine.send_admit(
        &holder_id,
        "admit blindable grant",
        DT_ADMIT,
        &holder.custody,
        &holder_state,
        ipex_limits(),
    )?;
    issuer_machine.ingest_inbound(
        &admit_frame,
        &IpexEvidence::sender(&holder_state),
        None,
        ipex_limits(),
    )?;
    assert_eq!(issuer_machine.route(), IpexRoute::Admit);

    let rehydrated = IpexExchangeMachine::rehydrate_from_frames(
        &[grant_frame, admit_frame],
        Some(&holder_id),
        &[grant_ev, IpexEvidence::sender(&holder_state)],
        &[Some(blind_ev), None],
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    assert_eq!(rehydrated, holder_machine);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn ipex_spurn_from_apply_offer_agree_and_grant_closes_exchange() -> TestOutcome {
    verify_spurn_from_apply_and_offer()?;
    verify_spurn_from_agree_and_grant()?;
    Ok(())
}

fn verify_spurn_from_apply_and_offer() -> TestOutcome {
    let applicant =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"spurn-12-applicant")?;
    let mut issuer =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"spurn-12-issuer")?;
    let applicant_id = applicant.identifier();
    let issuer_id = issuer.identifier();
    let cred = mint_v1_graduated_org_credential(
        &mut issuer,
        &applicant_id,
        ORG_ATTRIBUTES_JSON,
        b"spurn-12-cred",
    )?;
    let applicant_state = applicant.kel.state();
    let issuer_state = issuer.kel.state();

    // 1. Spurn directly from Apply (by Issuer).
    let StartedIpexExchange {
        machine: mut app_m1,
        frame: apply_f1,
    } = IpexExchangeMachine::start_apply(
        &OutboundApplyDraft {
            sender: &applicant_id,
            recipient: &issuer_id,
            schema_said: &cred.schema_said,
            attributes_json: "{}",
            message: "apply to be spurned",
            datetime: DT_APPLY,
        },
        &applicant.custody,
        &applicant_state,
        &CredentialProfile::standard(),
        json_limits(),
    )?;
    let mut iss_m1 = IpexExchangeMachine::accept_apply(
        &apply_f1,
        &applicant_state,
        &CredentialProfile::standard(),
        json_limits(),
    )?;
    let spurn_f1 = iss_m1.send_spurn(
        &issuer_id,
        "declining application",
        DT_SPURN,
        &issuer.custody,
        &issuer_state,
        ipex_limits(),
    )?;
    app_m1.ingest_inbound(
        &spurn_f1,
        &IpexEvidence::sender(&issuer_state),
        None,
        ipex_limits(),
    )?;
    assert_spurned_and_closed(&mut app_m1, &applicant, &applicant_state)?;

    // 2. Spurn from Direct Offer (by Applicant).
    let offer_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_state),
        anchor_state: None,
        chain: &[],
    };
    let StartedIpexExchange {
        machine: mut iss_m2,
        frame: offer_f2,
    } = IpexExchangeMachine::start_direct_offer(
        &OutboundOfferDraft {
            issuer: &issuer_id,
            intended_holder: &applicant_id,
            acdc_json: core::str::from_utf8(cred.compact_acdc.as_bytes())?,
            message: "offer to be spurned",
            datetime: DT_OFFER,
        },
        &issuer.custody,
        &offer_ev,
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    let mut app_m2 = IpexExchangeMachine::accept_direct_opener(
        &offer_f2,
        &applicant_id,
        &offer_ev,
        None,
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    let spurn_f2 = app_m2.send_spurn(
        &applicant_id,
        "declining offer",
        DT_SPURN,
        &applicant.custody,
        &applicant_state,
        ipex_limits(),
    )?;
    iss_m2.ingest_inbound(
        &spurn_f2,
        &IpexEvidence::sender(&applicant_state),
        None,
        ipex_limits(),
    )?;
    assert_spurned_and_closed(&mut iss_m2, &issuer, &issuer_state)
}

fn verify_spurn_from_agree_and_grant() -> TestOutcome {
    let applicant =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"spurn-34-applicant")?;
    let mut issuer =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"spurn-34-issuer")?;
    let applicant_id = applicant.identifier();
    let issuer_id = issuer.identifier();
    let cred = mint_v1_graduated_org_credential(
        &mut issuer,
        &applicant_id,
        ORG_ATTRIBUTES_JSON,
        b"spurn-34-cred",
    )?;
    let applicant_state = applicant.kel.state();
    let issuer_state = issuer.kel.state();

    // 3. Spurn from Agree (by Issuer).
    let offer_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_state),
        anchor_state: None,
        chain: &[],
    };
    let StartedIpexExchange {
        machine: mut iss_m3,
        frame: offer_f3,
    } = IpexExchangeMachine::start_direct_offer(
        &OutboundOfferDraft {
            issuer: &issuer_id,
            intended_holder: &applicant_id,
            acdc_json: core::str::from_utf8(cred.compact_acdc.as_bytes())?,
            message: "offer before agree-spurn",
            datetime: DT_OFFER,
        },
        &issuer.custody,
        &offer_ev,
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    let mut app_m3 = IpexExchangeMachine::accept_direct_opener(
        &offer_f3,
        &applicant_id,
        &offer_ev,
        None,
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    let agree_f3 = app_m3.send_agree(
        &applicant_id,
        "agree before spurn",
        DT_AGREE,
        &applicant.custody,
        &applicant_state,
        ipex_limits(),
    )?;
    iss_m3.ingest_inbound(
        &agree_f3,
        &IpexEvidence::sender(&applicant_state),
        None,
        ipex_limits(),
    )?;
    let spurn_f3 = iss_m3.send_spurn(
        &issuer_id,
        "issuer aborting at agree",
        DT_SPURN,
        &issuer.custody,
        &issuer_state,
        ipex_limits(),
    )?;
    app_m3.ingest_inbound(
        &spurn_f3,
        &IpexEvidence::sender(&issuer_state),
        None,
        ipex_limits(),
    )?;
    assert_spurned_and_closed(&mut app_m3, &applicant, &applicant_state)?;

    // 4. Spurn from Direct Grant (by Applicant).
    verify_spurn_from_direct_grant(&applicant, &issuer, &cred)
}

fn verify_spurn_from_direct_grant(
    applicant: &IssuedControllerNode,
    issuer: &IssuedControllerNode,
    cred: &V1CredentialFixture,
) -> TestOutcome {
    let applicant_id = applicant.identifier();
    let issuer_id = issuer.identifier();
    let applicant_state = applicant.kel.state();
    let issuer_state = issuer.kel.state();
    let grant_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: Some(&cred.registry_state),
        credential_state: Some(&cred.credential_state),
        issuer_state: Some(&issuer_state),
        anchor_state: Some(&issuer_state),
        chain: &[],
    };
    let StartedIpexExchange {
        machine: mut iss_m4,
        frame: grant_f4,
    } = IpexExchangeMachine::start_direct_grant(
        &OutboundGrantDraft {
            issuer: &issuer_id,
            recipient: &applicant_id,
            acdc_json: core::str::from_utf8(cred.full_acdc.as_bytes())?,
            v1_iss_json: Some(&cred.iss_body_json),
            blindable_iss_json: None,
            anchor_kel_event_json: Some(&cred.anchor_ixn_json),
            message: "direct grant to be spurned",
            datetime: DT_GRANT,
        },
        &issuer.custody,
        &grant_ev,
        None,
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    let mut app_m4 = IpexExchangeMachine::accept_direct_opener(
        &grant_f4,
        &applicant_id,
        &grant_ev,
        None,
        &CredentialProfile::standard(),
        ipex_limits(),
    )?;
    let spurn_f4 = app_m4.send_spurn(
        &applicant_id,
        "declining unsolicited grant",
        DT_SPURN,
        &applicant.custody,
        &applicant_state,
        ipex_limits(),
    )?;
    iss_m4.ingest_inbound(
        &spurn_f4,
        &IpexEvidence::sender(&applicant_state),
        None,
        ipex_limits(),
    )?;
    assert_spurned_and_closed(&mut iss_m4, issuer, &issuer_state)
}

fn assert_spurned_and_closed(
    machine: &mut IpexExchangeMachine,
    actor: &IssuedControllerNode,
    actor_state: &keri::KeyState<'_>,
) -> TestOutcome {
    assert_eq!(machine.route(), IpexRoute::Spurn);
    assert!(machine.conversation().is_terminal());
    let actor_id = actor.identifier();
    match machine.send_spurn(
        &actor_id,
        "second spurn on closed conversation",
        DT_SPURN,
        &actor.custody,
        actor_state,
        ipex_limits(),
    ) {
        Err(err) => {
            assert_ipex_closed_error(&err);
            Ok(())
        }
        Ok(_) => Err("send_spurn after Spurn unexpectedly succeeded".into()),
    }
}

// ============================================================================
// 2. Dual-TEL Staging (`stage_v1_tel_event`, `stage_blindable_tel_batch`) & `DossierBuilder`
// ============================================================================

fn assert_v1_tel_seal_and_source(
    staged: &StagedV1TelEvent,
    expected_seal_prefix: &Said<'static>,
    expected_tel_sn: u128,
    expected_tel_said: &Said<'static>,
) -> TestOutcome {
    let (ixn_msg, ixn_rest) = EventMessage::parse_with_genus(
        staged.anchored_interaction.interaction_frame.as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        CesrVersion::V1,
    )?;
    assert_eq!(ixn_rest, b"");
    let KeriEvent::Interaction(ixn) = ixn_msg.event() else {
        return Err("expected KeriEvent::Interaction for V1 TEL anchor".into());
    };
    let expected_seal = Seal::Event {
        i: Identifier::SelfAddressing(expected_seal_prefix.clone()),
        s: Number::new(expected_tel_sn),
        d: expected_tel_said.clone(),
    };
    assert_eq!(ixn.anchors(), core::slice::from_ref(&expected_seal));

    let (tel_msg, tel_rest) = TelMessage::parse_with_genus(
        staged.tel_frame.as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        CesrVersion::V1,
    )?;
    assert_eq!(tel_rest, b"");
    let src = tel_msg.source().ok_or("TelMessage missing -G TelSource")?;
    assert_eq!(src.sn().value(), staged.anchored_interaction.sn.value());
    assert_eq!(
        src.said(),
        staged.anchored_interaction.interaction_said.as_said()
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn stage_v1_tel_event_anchors_vcp_iss_rev_and_verifies_registry_lifecycle() -> TestOutcome {
    let mut issuer =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"v1-tel-staging")?;
    let holder =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"v1-tel-holder")?;
    let issuer_id = issuer.identifier();

    // 1. Stage `vcp`: interaction seal MUST have `i == registry_said` (`vcp_said`).
    let vcp_ser = RegistryInceptionBuilder::new(issuer_id.clone(), salt128_nonce(b"vcp-nonce")?)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let vcp_tel = TelEvent::deserialize(vcp_ser.as_bytes(), json_limits())?;
    let staged_vcp =
        stage_v1_tel_event(&mut issuer.ledger, &issuer.custody, &issuer.kel, &vcp_tel)?;
    assert_v1_tel_seal_and_source(&staged_vcp, vcp_ser.said(), 0, vcp_ser.said())?;
    issuer.commit_interaction(&staged_vcp.anchored_interaction.interaction_frame)?;
    let reg_state =
        verifier().incept_credential_registry(staged_vcp.tel_frame.as_bytes(), &issuer.kel)?;
    assert_eq!(reg_state.id(), vcp_ser.said());

    // 2. Stage `iss`: interaction seal MUST have `i == credential_said`.
    let acdc =
        AcdcBuilder::with_schema_said(issuer_id, parse_said_str(SELO_ORGANIZATION_SCHEMA_SAID)?)
            .registry(vcp_ser.said().clone())
            .targeted_attributes(holder.identifier(), Some(ORG_ATTRIBUTES_JSON))?
            .build()?;
    let iss_ser = IssueBuilder::new(acdc.said().clone(), vcp_ser.said().clone(), DT_ISS).build()?;
    let iss_tel = TelEvent::deserialize(iss_ser.as_bytes(), json_limits())?;
    let staged_iss =
        stage_v1_tel_event(&mut issuer.ledger, &issuer.custody, &issuer.kel, &iss_tel)?;
    assert_v1_tel_seal_and_source(&staged_iss, acdc.said(), 0, iss_ser.said())?;
    issuer.commit_interaction(&staged_iss.anchored_interaction.interaction_frame)?;
    let cred_issued =
        verifier().issue_credential(&reg_state, staged_iss.tel_frame.as_bytes(), &issuer.kel)?;
    assert_eq!(cred_issued.status(), CredentialStatus::Issued);

    // 3. Stage `rev`: interaction seal MUST have `i == credential_said`, `s == 1`.
    verify_v1_tel_revocation_stage(
        &mut issuer,
        &reg_state,
        &cred_issued,
        &vcp_ser,
        &acdc,
        &iss_ser,
    )
}

fn verify_v1_tel_revocation_stage(
    issuer: &mut IssuedControllerNode,
    reg_state: &RegistryState,
    cred_issued: &CredentialState,
    vcp_ser: &SerializedEvent,
    acdc: &SerializedAcdc,
    iss_ser: &SerializedEvent,
) -> TestOutcome {
    let rev_ser = RevokeBuilder::new(
        acdc.said().clone(),
        vcp_ser.said().clone(),
        iss_ser.said().clone(),
        DT_REV,
    )
    .build()?;
    let rev_tel = TelEvent::deserialize(rev_ser.as_bytes(), json_limits())?;
    let staged_rev =
        stage_v1_tel_event(&mut issuer.ledger, &issuer.custody, &issuer.kel, &rev_tel)?;
    assert_v1_tel_seal_and_source(&staged_rev, acdc.said(), 1, rev_ser.said())?;
    issuer.commit_interaction(&staged_rev.anchored_interaction.interaction_frame)?;
    let cred_revoked = verifier().revoke_credential(
        reg_state,
        cred_issued,
        staged_rev.tel_frame.as_bytes(),
        &issuer.kel,
    )?;
    assert_eq!(cred_revoked.status(), CredentialStatus::Revoked);
    assert_eq!(cred_revoked.sn().value(), 1);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn stage_blindable_tel_batch_frames_cesr_v2_attachments_and_enforces_batch_bounds() -> TestOutcome {
    let mut issuer =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"blindable-batch-iss")?;
    let holder =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"blindable-batch-hld")?;

    // Reject empty (0) and > 64 (65) batches without mutating pending_interaction.
    verify_blindable_batch_size_bounds(&mut issuer)?;

    // Build `rip` + `bup` (with BlindedStateQuadruples) + `upd` (with BoundStateSextuples).
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.identifier(),
        salt128_nonce(b"batch-rip-uuid")?,
        DT_ISS,
    )
    .build()?;
    let acdc_said = synthetic_said(b"blindable-governed-acdc")?;

    let bup_uuid = salt256_nonce(b"batch-bup-uuid")?;
    let blid_block = BlidAttributeBlock {
        uuid: bup_uuid.clone(),
        disclosure: TransactionDisclosure {
            acdc: Some(acdc_said.clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        binding: None,
    };
    let bup_blid = blid_block.blid(DigestCode::Blake3_256)?;
    let bup = BlindedStateUpdateBuilder::new(
        rip.said().clone(),
        1,
        rip.said().clone(),
        DT_ISS,
        bup_blid.clone(),
    )
    .build()?;
    let quad = BlindedStateQuadruple {
        blid: bup_blid.as_matter().clone(),
        uuid: bup_uuid,
        acdc: said_to_noncer(&acdc_said)?,
        state: Labeler::from_text("issued")?,
    };
    let quadruples = BlindedStateQuadruples::from_quadruples(core::slice::from_ref(&quad))?;

    let bound_uuid = salt256_nonce(b"batch-upd-bound-uuid")?;
    let holder_icp_said = holder.kel.state().latest_said().clone().into_static();
    let bound_block = BlidAttributeBlock {
        uuid: bound_uuid.clone(),
        disclosure: TransactionDisclosure {
            acdc: Some(acdc_said.clone()),
            state: Some(TransactionState::new(Cow::Borrowed("revoked"))?),
        },
        binding: Some(KeyStateBinding::Event {
            sn: Number::new(0),
            said: holder_icp_said.clone(),
        }),
    };
    let bound_blid = bound_block.blid(DigestCode::Blake3_256)?;
    let upd = BoundStateUpdateBuilder::new(rip.said().clone(), 2, bup.said().clone(), DT_REV)
        .acdc(acdc_said.clone())
        .state(TransactionState::new(Cow::Borrowed("revoked"))?)
        .build()?;
    let sextuple = BoundStateSextuple {
        blid: bound_blid.as_matter().clone(),
        uuid: bound_uuid,
        acdc: said_to_noncer(&acdc_said)?,
        state: Labeler::from_text("revoked")?,
        bound_sn: Number::new(0),
        bound_said: said_to_noncer(&holder_icp_said)?,
    };
    let sextuples = BoundStateSextuples::from_sextuples(core::slice::from_ref(&sextuple))?;

    let items = [
        BlindableTelBatchItem {
            event: &rip,
            blinded: None,
            bound: None,
        },
        BlindableTelBatchItem {
            event: &bup,
            blinded: Some(&quadruples),
            bound: None,
        },
        BlindableTelBatchItem {
            event: &upd,
            blinded: None,
            bound: Some(&sextuples),
        },
    ];
    let staged =
        stage_blindable_tel_batch(&mut issuer.ledger, &issuer.custody, &issuer.kel, &items)?;
    verify_staged_blindable_batch(
        &mut issuer,
        &staged,
        &[&rip, &bup, &upd],
        &quad,
        &sextuple,
        &blid_block,
    )
}

fn verify_blindable_batch_size_bounds(issuer: &mut IssuedControllerNode) -> TestOutcome {
    assert!(matches!(
        stage_blindable_tel_batch(&mut issuer.ledger, &issuer.custody, &issuer.kel, &[]),
        Err(ControllerError::TelBatchSize { count: 0, max: 64 })
    ));
    assert!(issuer.ledger.pending_interaction().is_none());

    let mut events: Vec<SerializedBlindableEvent> = Vec::with_capacity(65);
    for idx in 0u8..65u8 {
        let nonce_tag = [b'o', b'v', b'r', idx];
        let rip = BlindableRegistryInceptionBuilder::new(
            issuer.identifier(),
            salt128_nonce(&nonce_tag)?,
            DT_ISS,
        )
        .build()?;
        events.push(rip);
    }
    let oversize_items: Vec<BlindableTelBatchItem<'_>> = events
        .iter()
        .map(|ev| BlindableTelBatchItem {
            event: ev,
            blinded: None,
            bound: None,
        })
        .collect();
    assert!(matches!(
        stage_blindable_tel_batch(
            &mut issuer.ledger,
            &issuer.custody,
            &issuer.kel,
            &oversize_items
        ),
        Err(ControllerError::TelBatchSize { count: 65, max: 64 })
    ));
    assert!(issuer.ledger.pending_interaction().is_none());
    Ok(())
}

fn verify_staged_blindable_batch(
    issuer: &mut IssuedControllerNode,
    staged: &StagedBlindableTelBatch,
    events: &[&SerializedBlindableEvent; 3],
    expected_quad: &BlindedStateQuadruple<'static>,
    expected_sextuple: &BoundStateSextuple<'static>,
    blid_block: &BlidAttributeBlock<'static>,
) -> TestOutcome {
    assert_eq!(staged.tel_frames.len(), 3);
    let (ixn_msg, ixn_rest) = EventMessage::parse_with_genus(
        staged.anchored_interaction.interaction_frame.as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        CesrVersion::V1,
    )?;
    assert_eq!(ixn_rest, b"");
    let KeriEvent::Interaction(ixn) = ixn_msg.event() else {
        return Err("expected single anchoring ixn for blindable batch".into());
    };
    let expected_seals: Vec<Seal<'static>> = events
        .iter()
        .map(|ev| Seal::Event {
            i: Identifier::SelfAddressing(ev.registry().clone()),
            s: ev.sn(),
            d: ev.said().clone(),
        })
        .collect();
    assert_eq!(ixn.anchors(), expected_seals.as_slice());

    let expected_source = TelSource::new(
        Number::new(staged.anchored_interaction.sn.value()),
        staged
            .anchored_interaction
            .interaction_said
            .as_said()
            .clone(),
    );
    verify_blindable_v2_frames(
        &staged.tel_frames,
        &expected_source,
        expected_quad,
        expected_sextuple,
    )?;

    issuer.commit_interaction(&staged.anchored_interaction.interaction_frame)?;
    let s0 = verifier().incept_blindable_registry(events[0].as_bytes(), &issuer.kel)?;
    let s1 = verifier().advance_blindable_registry(&s0, events[1].as_bytes(), &issuer.kel)?;
    let revealed = s1.reveal(blid_block)?;
    assert_eq!(
        revealed.state.as_ref().map(TransactionState::as_str),
        Some("issued")
    );
    let s2 = verifier().advance_blindable_registry(&s1, events[2].as_bytes(), &issuer.kel)?;
    assert_eq!(s2.sn().value(), 2);
    Ok(())
}

fn verify_blindable_v2_frames(
    frames: &[CesrFrame],
    expected_source: &TelSource<'static>,
    expected_quad: &BlindedStateQuadruple<'static>,
    expected_sextuple: &BoundStateSextuple<'static>,
) -> TestOutcome {
    let (m0, r0) = BlindableTelMessage::parse_with_genus(
        frames[0].as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        CesrVersion::V2,
    )?;
    let (m1, r1) = BlindableTelMessage::parse_with_genus(
        frames[1].as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        CesrVersion::V2,
    )?;
    let (m2, r2) = BlindableTelMessage::parse_with_genus(
        frames[2].as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        CesrVersion::V2,
    )?;
    assert!(r0.is_empty() && r1.is_empty() && r2.is_empty());
    verify_single_blindable_frame_source(&m0, expected_source);
    verify_single_blindable_frame_source(&m1, expected_source);
    verify_single_blindable_frame_source(&m2, expected_source);
    assert!(m0.blinded_quadruples().is_empty() && m0.bound_sextuples().is_empty());
    assert_eq!(
        m1.blinded_quadruples(),
        core::slice::from_ref(expected_quad)
    );
    assert_eq!(
        m2.bound_sextuples(),
        core::slice::from_ref(expected_sextuple)
    );
    Ok(())
}

fn verify_single_blindable_frame_source(
    msg: &BlindableTelMessage<'_>,
    expected_source: &TelSource<'static>,
) {
    assert_eq!(msg.source(), Some(expected_source));
    assert_ne!(msg.sigs(), []);
}

#[test]
#[cfg_attr(miri, ignore)]
fn dossier_builder_rejects_missing_or_untyped_edges_and_stages_digest_seal_anchor() -> TestOutcome {
    let mut curator =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"dossier-curator")?;
    let subject =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"dossier-subject")?;
    let dossier_schema_said = synthetic_said(b"selo-custom-dossier-schema-v1")?;

    // 1. Rejects empty edges (both omitted `.edges(...)` and empty iterator).
    assert!(matches!(
        DossierBuilder::new(curator.identifier(), dossier_schema_said.clone()).build(),
        Err(DossierBuildError::EmptyEdges)
    ));
    assert!(matches!(
        DossierBuilder::new(curator.identifier(), dossier_schema_said.clone())
            .edges(Some(EdgeOperator::Ni2I), Vec::<EdgeRule<'static>>::new()),
        Err(DossierBuildError::EmptyEdges)
    ));

    // 2. Rejects any edge missing `.with_schema(...)`.
    let untyped_edge = EdgeRule::new("evidentum", synthetic_said(b"target-node")?);
    assert!(matches!(
        DossierBuilder::new(curator.identifier(), dossier_schema_said.clone())
            .edges(Some(EdgeOperator::Ni2I), [untyped_edge]),
        Err(DossierBuildError::MissingEdgeSchema)
    ));

    // 3. Rejects anchoring a dossier authored by `curator` onto a different controller's KEL.
    verify_dossier_cross_controller_aid_mismatch_rejected(&curator, &dossier_schema_said)?;

    // 4. Valid untargeted Dossier with sealed `e` & `r` + `build_and_stage_anchor` + `verify_dossier`.
    verify_anchored_dossier_end_to_end(&mut curator, &subject.identifier(), &dossier_schema_said)
}

fn verify_dossier_cross_controller_aid_mismatch_rejected(
    curator: &IssuedControllerNode,
    dossier_schema_said: &Said<'static>,
) -> TestOutcome {
    let mut other_controller = IssuedControllerNode::incept_with_algorithm(
        KeyAlgorithm::Ed25519,
        b"dossier-other-controller",
    )?;
    assert_ne!(other_controller.aid, curator.aid);
    let valid_edge = EdgeRule::new("evidentum", synthetic_said(b"target-node")?)
        .with_schema(parse_said_str(SELO_ORGANIZATION_SCHEMA_SAID)?);
    let cross_aid_attempt = DossierBuilder::new(curator.identifier(), dossier_schema_said.clone())
        .edges(Some(EdgeOperator::Ni2I), [valid_edge])?
        .build_and_stage_anchor(
            &mut other_controller.ledger,
            &other_controller.custody,
            &other_controller.kel,
        );
    assert!(matches!(
        cross_aid_attempt,
        Err(DossierBuildError::Controller(ControllerError::AidMismatch))
    ));
    assert!(other_controller.ledger.pending_interaction().is_none());
    Ok(())
}

fn verify_anchored_dossier_end_to_end(
    curator: &mut IssuedControllerNode,
    subject_id: &Identifier<'static>,
    dossier_schema_said: &Said<'static>,
) -> TestOutcome {
    let org_schema_said = parse_said_str(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let vcp_ser =
        RegistryInceptionBuilder::new(curator.identifier(), salt128_nonce(b"dossier-vcp")?)
            .config(vec![ConfigTrait::NoBackers])
            .build()?;
    let vcp_tel = TelEvent::deserialize(vcp_ser.as_bytes(), json_limits())?;
    let staged_vcp = stage_v1_tel_event(
        &mut curator.ledger,
        &curator.custody,
        &curator.kel,
        &vcp_tel,
    )?;
    curator.commit_interaction(&staged_vcp.anchored_interaction.interaction_frame)?;

    let org_acdc = AcdcBuilder::with_schema_said(curator.identifier(), org_schema_said.clone())
        .registry(vcp_ser.said().clone())
        .targeted_attributes(subject_id.clone(), Some(ORG_ATTRIBUTES_JSON))?
        .build()?;
    let iss_ser =
        IssueBuilder::new(org_acdc.said().clone(), vcp_ser.said().clone(), DT_ISS).build()?;
    let iss_tel = TelEvent::deserialize(iss_ser.as_bytes(), json_limits())?;
    let staged_iss = stage_v1_tel_event(
        &mut curator.ledger,
        &curator.custody,
        &curator.kel,
        &iss_tel,
    )?;
    curator.commit_interaction(&staged_iss.anchored_interaction.interaction_frame)?;

    let typed_edge =
        EdgeRule::new("organization", org_acdc.said().clone()).with_schema(org_schema_said);
    let StagedDossierAnchor {
        dossier,
        anchored_interaction,
    } = DossierBuilder::new(curator.identifier(), dossier_schema_said.clone())
        .untargeted_attributes("{\"dt\":\"2026-04-01T10:10:00.000000+00:00\"}")?
        .edges(Some(EdgeOperator::Ni2I), [typed_edge])?
        .rules(
            "{\"d\":\"\",\"curationPolicy\":{\"l\":\"All evidentia verified at assembly time.\"}}",
        )?
        .build_and_stage_anchor(&mut curator.ledger, &curator.custody, &curator.kel)?;

    verify_dossier_sections_seal_and_verifier(
        curator,
        &dossier,
        &anchored_interaction.interaction_frame,
        &org_acdc,
        &staged_vcp.tel_frame,
        &staged_iss.tel_frame,
        dossier_schema_said,
    )
}

fn verify_dossier_sections_seal_and_verifier(
    curator: &mut IssuedControllerNode,
    dossier: &SerializedAcdc,
    anchor_frame: &CesrFrame,
    org_acdc: &SerializedAcdc,
    vcp_frame: &CesrFrame,
    iss_frame: &CesrFrame,
    dossier_schema_said: &Said<'static>,
) -> TestOutcome {
    let parsed_dossier = Acdc::deserialize(dossier.as_bytes(), json_limits())?;
    assert_eq!(
        IssueePresence::extract(&parsed_dossier)?,
        IssueePresence::Untargeted
    );
    let Some(AcdcField::Block(edges_block)) = parsed_dossier.edges() else {
        return Err("dossier missing expanded sealed `e` block".into());
    };
    let Some(AcdcField::Block(rules_block)) = parsed_dossier.rules() else {
        return Err("dossier missing expanded sealed `r` block".into());
    };
    SadCodes::verify_saidified_map(edges_block.payload().as_bytes(), json_limits())?;
    SadCodes::verify_saidified_map(rules_block.payload().as_bytes(), json_limits())?;

    let (ixn_msg, _) = EventMessage::parse_with_genus(
        anchor_frame.as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        CesrVersion::V1,
    )?;
    let KeriEvent::Interaction(ixn) = ixn_msg.event() else {
        return Err("expected interaction anchoring dossier digest".into());
    };
    assert_eq!(
        ixn.anchors(),
        &[Seal::Digest {
            d: dossier.said().clone()
        }]
    );

    curator.commit_interaction(anchor_frame)?;
    let pinned_dossier_schema = SaidPinnedSchema::from_said(dossier_schema_said.clone());
    let outcome = verifier().verify_dossier(
        &DossierPresentation {
            root_dossier_json: dossier.as_bytes(),
            evidentia_acdc_jsons: &[org_acdc.as_bytes()],
            kel_streams: &[&curator.kel_stream],
            tel_frames: &[vcp_frame.as_bytes(), iss_frame.as_bytes()],
            blindable_openings: &[],
            schemas: &[&pinned_dossier_schema],
            custom_schema_policy: CustomSchemaPolicy::AllowValidatedCustom,
            freshness_rules: &[],
            derivative: None,
        },
        DossierHorizon::CurrentHead {
            eval_time: UtcTimestamp::parse("2026-04-02T00:00:00.000000+00:00")?,
        },
    )?;
    assert!(matches!(
        outcome,
        DossierOutcome::Valid(ref verified)
            if &verified.dossier_said == dossier.said()
                && verified.curator_aid == curator.identifier()
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn dossier_builder_retains_registry_untargeted_attributes_and_rules() -> TestOutcome {
    let curator = Identifier::SelfAddressing(synthetic_said(b"dossier-guard-curator")?);
    let schema_said = synthetic_said(b"dossier-guard-schema")?;
    let reg_said = synthetic_said(b"dossier-guard-registry")?;
    let edge = EdgeRule::new("organization", synthetic_said(b"dossier-guard-org")?)
        .with_schema(parse_said_str(SELO_ORGANIZATION_SCHEMA_SAID)?);
    let dossier = DossierBuilder::new(curator, schema_said)
        .registry(reg_said.clone())
        .untargeted_attributes(r#"{"dt":"2026-10-01T00:00:00Z","title":"audit"}"#)?
        .edges(Some(EdgeOperator::Ni2I), [edge])?
        .rules(r#"{"disclaimer":{"l":"terms"}}"#)?
        .build()?;

    let parsed = Acdc::deserialize(dossier.as_bytes(), json_limits())?;
    assert_eq!(parsed.registry(), Some(&AcdcField::Said(reg_said)));
    let serialized_json = core::str::from_utf8(dossier.as_bytes())?;
    assert!(serialized_json.contains(r#""title":"audit""#));
    assert!(serialized_json.contains(r#""disclaimer""#));
    Ok(())
}

// ============================================================================
// 3. `MultisigCoordinator` (`M2` Weight Ordering, `M3` `ondex` Guard, Dual-Threshold)
// ============================================================================

struct MultisigMemberSlot {
    active_pair: SoftwareKeyPair,
    next_pair: SoftwareKeyPair,
    next_next_pair: SoftwareKeyPair,
    participant: MultisigParticipant,
}

impl MultisigMemberSlot {
    fn from_tag(tag: &[u8], slot: u8) -> Result<Self, Box<dyn Error>> {
        let active_pair =
            SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_tag(tag, slot * 3)?)?;
        let next_pair =
            SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_tag(tag, slot * 3 + 1)?)?;
        let next_next_pair =
            SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_tag(tag, slot * 3 + 2)?)?;
        let participant = MultisigParticipant {
            verifying_key: active_pair.verifying_key(),
            next_key_digest: next_pair.pre_rotation_commitment()?,
        };
        Ok(Self {
            active_pair,
            next_pair,
            next_next_pair,
            participant,
        })
    }

    fn rotated_participant(&self) -> Result<MultisigParticipant, CustodyError> {
        Ok(MultisigParticipant {
            verifying_key: self.next_pair.verifying_key(),
            next_key_digest: self.next_next_pair.pre_rotation_commitment()?,
        })
    }
}

fn sorted_three_member_slots(tag: &[u8]) -> Result<[MultisigMemberSlot; 3], Box<dyn Error>> {
    let mut vec_slots = vec![
        MultisigMemberSlot::from_tag(tag, 0)?,
        MultisigMemberSlot::from_tag(tag, 1)?,
        MultisigMemberSlot::from_tag(tag, 2)?,
    ];
    vec_slots.sort_by_key(|s| s.active_pair.verifying_key().to_qb64());
    let Ok(arr): Result<[MultisigMemberSlot; 3], _> = vec_slots.try_into() else {
        return Err("expected 3 slots".into());
    };
    Ok(arr)
}

#[test]
#[cfg_attr(miri, ignore)]
fn multisig_two_of_three_simple_inception_interaction_rotation_and_share_guards() -> TestOutcome {
    let [s0, s1, s2] = sorted_three_member_slots(b"msig-2of3-simple")?;
    // Pass participants in reverse order (`[s2, s0, s1]` — deliberately unsorted!).
    let unsorted_participants = vec![
        s2.participant.clone(),
        s0.participant.clone(),
        s1.participant.clone(),
    ];
    let mut coordinator = MultisigCoordinator::new();
    let icp_notice = coordinator.propose_inception(MultisigInceptionSpec {
        participants: unsorted_participants,
        signing_threshold: SigningThreshold::Simple(2),
        next_threshold: SigningThreshold::Simple(2),
        witnesses: Vec::new(),
        witness_threshold: 0,
        delegator: None,
    })?;
    assert_eq!(icp_notice.wake_class, WakeClass::UserActionRequired);
    verify_canonical_simple_pair_sorting(&icp_notice, &[&s0, &s1, &s2])?;

    let icp_frame =
        verify_inception_share_guards_and_quorum(&mut coordinator, &icp_notice, &s0, &s2)?;
    let mut kel_stream = icp_frame.as_bytes().to_vec();
    let kel0 = verifier().verify_kel_stream(&kel_stream)?;

    verify_multisig_interaction_and_rotation(
        &mut coordinator,
        &mut kel_stream,
        &kel0,
        &[s0, s1, s2],
    )
}

fn verify_canonical_simple_pair_sorting(
    notice: &MultisigCoSignNotice,
    sorted_expected: &[&MultisigMemberSlot; 3],
) -> TestOutcome {
    let KeriEvent::Inception(icp) =
        KeriEvent::deserialize(&notice.canonical_event_bytes, json_limits())?
    else {
        return Err("expected KeriEvent::Inception".into());
    };
    let expected_keys: Vec<VerifyingKey<'static>> = sorted_expected
        .iter()
        .map(|s| s.active_pair.verifying_key())
        .collect();
    let expected_next: Vec<Digest<'static>> = sorted_expected
        .iter()
        .map(|s| s.participant.next_key_digest.clone())
        .collect();
    assert_eq!(icp.keys(), expected_keys.as_slice());
    assert_eq!(icp.next_keys(), expected_next.as_slice());
    Ok(())
}

fn verify_inception_share_guards_and_quorum(
    coordinator: &mut MultisigCoordinator,
    notice: &MultisigCoSignNotice,
    slot0: &MultisigMemberSlot,
    slot2: &MultisigMemberSlot,
) -> Result<CesrFrame, Box<dyn Error>> {
    let outsider =
        SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_tag(b"msig-outsider", 99)?)?;
    let oob_share = slot0
        .active_pair
        .sign_indexed(&notice.canonical_event_bytes, 3, Some(3))?;
    assert!(matches!(
        coordinator.ingest_share(&notice.coordinate, oob_share),
        Err(MultisigError::IndexOutOfBounds { index: 3 })
    ));

    let forged_share = outsider.sign_indexed(&notice.canonical_event_bytes, 0, Some(0))?;
    assert!(matches!(
        coordinator.ingest_share(&notice.coordinate, forged_share),
        Err(MultisigError::InvalidSignatureShare)
    ));

    let valid_share0 = slot0
        .active_pair
        .sign_indexed(&notice.canonical_event_bytes, 0, Some(0))?;
    assert_eq!(
        coordinator.ingest_share(&notice.coordinate, valid_share0.clone())?,
        MultisigProgress::AwaitingQuorum { accepted_count: 1 }
    );
    assert!(matches!(
        coordinator.ingest_share(&notice.coordinate, valid_share0),
        Err(MultisigError::DuplicateShare { index: 0 })
    ));

    let valid_share2 = slot2
        .active_pair
        .sign_indexed(&notice.canonical_event_bytes, 2, Some(2))?;
    let MultisigProgress::QuorumMet { assembled_frame } =
        coordinator.ingest_share(&notice.coordinate, valid_share2)?
    else {
        return Err("expected QuorumMet on 2nd valid 2-of-3 inception share".into());
    };
    Ok(assembled_frame)
}

fn verify_multisig_interaction_and_rotation(
    coordinator: &mut MultisigCoordinator,
    kel_stream: &mut Vec<u8>,
    kel0: &VerifiedKel,
    slots: &[MultisigMemberSlot; 3],
) -> TestOutcome {
    let ixn_notice = coordinator.propose_interaction(
        kel0,
        vec![Seal::Digest {
            d: synthetic_said(b"msig-ixn-anchor")?,
        }],
    )?;
    assert_eq!(ixn_notice.wake_class, WakeClass::UserActionRequired);
    let ixn_s0 =
        slots[0]
            .active_pair
            .sign_indexed(&ixn_notice.canonical_event_bytes, 0, Some(0))?;
    let ixn_s1 =
        slots[1]
            .active_pair
            .sign_indexed(&ixn_notice.canonical_event_bytes, 1, Some(1))?;
    assert_eq!(
        coordinator.ingest_share(&ixn_notice.coordinate, ixn_s0)?,
        MultisigProgress::AwaitingQuorum { accepted_count: 1 }
    );
    let MultisigProgress::QuorumMet {
        assembled_frame: ixn_frame,
    } = coordinator.ingest_share(&ixn_notice.coordinate, ixn_s1)?
    else {
        return Err("expected QuorumMet on 2nd interaction share".into());
    };
    kel_stream.extend_from_slice(ixn_frame.as_bytes());
    let kel1 = verifier().verify_kel_stream(kel_stream)?;

    let rot_notice = coordinator.propose_rotation(MultisigRotationSpec {
        prior_kel: &kel1,
        new_participants: vec![
            slots[0].rotated_participant()?,
            slots[1].rotated_participant()?,
            slots[2].rotated_participant()?,
        ],
        new_signing_threshold: SigningThreshold::Simple(2),
        new_next_threshold: SigningThreshold::Simple(2),
    })?;
    assert_eq!(rot_notice.wake_class, WakeClass::UserActionRequired);
    let rot_s1 = slots[1]
        .next_pair
        .sign_indexed(&rot_notice.canonical_event_bytes, 1, Some(1))?;
    let rot_s2 = slots[2]
        .next_pair
        .sign_indexed(&rot_notice.canonical_event_bytes, 2, Some(2))?;
    assert_eq!(
        coordinator.ingest_share(&rot_notice.coordinate, rot_s1)?,
        MultisigProgress::AwaitingQuorum { accepted_count: 1 }
    );
    let MultisigProgress::QuorumMet {
        assembled_frame: rot_frame,
    } = coordinator.ingest_share(&rot_notice.coordinate, rot_s2)?
    else {
        return Err("expected QuorumMet on 2nd rotation share".into());
    };
    kel_stream.extend_from_slice(rot_frame.as_bytes());
    let kel2 = verifier().verify_kel_stream(kel_stream)?;
    assert_eq!(kel2.state().sn().value(), 2);
    Ok(())
}

fn single_clause_half_half_one() -> Result<SigningThreshold, Box<dyn Error>> {
    let half = Weight::new(1, 2)?;
    let wt = WeightedThreshold::from_nested(vec![vec![half, half, Weight::ONE]])?;
    Ok(SigningThreshold::Weighted(wt))
}

#[test]
#[cfg_attr(miri, ignore)]
fn multisig_m2_weighted_threshold_preserves_caller_participant_slot_order() -> TestOutcome {
    let [low, mid, high] = sorted_three_member_slots(b"msig-m2-weighted")?;
    // Intentionally place `low` (alphabetically FIRST qb64!) at slot index 2 where weight == `1`!
    // If `propose_inception` sorted participants, `low` would shift to index 0 (weight `1/2`).
    let caller_order = vec![
        high.participant.clone(),
        mid.participant.clone(),
        low.participant.clone(),
    ];
    let weighted = single_clause_half_half_one()?;

    // Case A: `signing_threshold` is `Weighted`, `next_threshold` is `Simple(2)`.
    let mut signing_weighted_coord = MultisigCoordinator::new();
    let signing_weighted_notice =
        signing_weighted_coord.propose_inception(MultisigInceptionSpec {
            participants: caller_order.clone(),
            signing_threshold: weighted.clone(),
            next_threshold: SigningThreshold::Simple(2),
            witnesses: Vec::new(),
            witness_threshold: 0,
            delegator: None,
        })?;
    verify_weighted_slot_order_and_full_weight_quorum(
        &mut signing_weighted_coord,
        &signing_weighted_notice,
        &[&high, &mid, &low],
    )?;

    // Case B: `signing_threshold` is `Simple(2)`, `next_threshold` is `Weighted`.
    let mut next_weighted_coord = MultisigCoordinator::new();
    let next_weighted_notice = next_weighted_coord.propose_inception(MultisigInceptionSpec {
        participants: caller_order,
        signing_threshold: SigningThreshold::Simple(2),
        next_threshold: weighted,
        witnesses: Vec::new(),
        witness_threshold: 0,
        delegator: None,
    })?;
    let KeriEvent::Inception(icp_next_weighted) =
        KeriEvent::deserialize(&next_weighted_notice.canonical_event_bytes, json_limits())?
    else {
        return Err("expected KeriEvent::Inception".into());
    };
    assert_eq!(
        icp_next_weighted.keys(),
        &[
            high.active_pair.verifying_key(),
            mid.active_pair.verifying_key(),
            low.active_pair.verifying_key()
        ]
    );
    assert_eq!(
        icp_next_weighted.next_keys(),
        &[
            high.participant.next_key_digest,
            mid.participant.next_key_digest,
            low.participant.next_key_digest
        ]
    );
    Ok(())
}

fn verify_weighted_slot_order_and_full_weight_quorum(
    coordinator: &mut MultisigCoordinator,
    notice: &MultisigCoSignNotice,
    expected_order: &[&MultisigMemberSlot; 3],
) -> TestOutcome {
    let KeriEvent::Inception(icp) =
        KeriEvent::deserialize(&notice.canonical_event_bytes, json_limits())?
    else {
        return Err("expected KeriEvent::Inception".into());
    };
    let expected_keys: Vec<VerifyingKey<'static>> = expected_order
        .iter()
        .map(|s| s.active_pair.verifying_key())
        .collect();
    assert_eq!(icp.keys(), expected_keys.as_slice());

    // Slot 2 (`low`) holds weight `1`, so its single signature satisfies `[1/2, 1/2, 1]`!
    let full_weight_share =
        expected_order[2]
            .active_pair
            .sign_indexed(&notice.canonical_event_bytes, 2, Some(2))?;
    let MultisigProgress::QuorumMet { assembled_frame } =
        coordinator.ingest_share(&notice.coordinate, full_weight_share)?
    else {
        return Err("slot 2 with weight 1 should satisfy Weighted([1/2, 1/2, 1]) alone".into());
    };
    let verified = verifier().verify_kel_stream(assembled_frame.as_bytes())?;
    assert_eq!(verified.state().keys(), expected_keys.as_slice());
    Ok(())
}

fn incept_two_of_n_multisig_kel(
    slots: &[&MultisigMemberSlot],
    threshold: &SigningThreshold,
) -> Result<(Vec<u8>, VerifiedKel), Box<dyn Error>> {
    let mut coordinator = MultisigCoordinator::new();
    let notice = coordinator.propose_inception(MultisigInceptionSpec {
        participants: slots.iter().map(|s| s.participant.clone()).collect(),
        signing_threshold: threshold.clone(),
        next_threshold: threshold.clone(),
        witnesses: Vec::new(),
        witness_threshold: 0,
        delegator: None,
    })?;
    let sig0 = slots[0]
        .active_pair
        .sign_indexed(&notice.canonical_event_bytes, 0, Some(0))?;
    let sig1 = slots[1]
        .active_pair
        .sign_indexed(&notice.canonical_event_bytes, 1, Some(1))?;
    let _ = coordinator.ingest_share(&notice.coordinate, sig0)?;
    let MultisigProgress::QuorumMet { assembled_frame } =
        coordinator.ingest_share(&notice.coordinate, sig1)?
    else {
        return Err("expected QuorumMet on 2-signer inception".into());
    };
    let stream = assembled_frame.as_bytes().to_vec();
    let kel = verifier().verify_kel_stream(&stream)?;
    Ok((stream, kel))
}

#[test]
#[cfg_attr(miri, ignore)]
fn multisig_m3_stripped_ondex_and_wrong_ondex_fail_without_capturing_slot() -> TestOutcome {
    let [s0, s1, s2] = sorted_three_member_slots(b"msig-m3-ondex-attack")?;
    let (mut kel_stream, kel0) =
        incept_two_of_n_multisig_kel(&[&s0, &s1, &s2], &SigningThreshold::Simple(2))?;

    let mut coordinator = MultisigCoordinator::new();
    let rot_notice = coordinator.propose_rotation(MultisigRotationSpec {
        prior_kel: &kel0,
        new_participants: vec![
            s0.rotated_participant()?,
            s1.rotated_participant()?,
            s2.rotated_participant()?,
        ],
        new_signing_threshold: SigningThreshold::Simple(2),
        new_next_threshold: SigningThreshold::Simple(2),
    })?;

    // Signer 0's genuine dual-indexed signature (`index = 0, ondex = Some(0)`).
    let genuine_sig0 = s0
        .next_pair
        .sign_indexed(&rot_notice.canonical_event_bytes, 0, Some(0))?;
    assert_eq!(genuine_sig0.ondex(), Some(0));

    // Attack 1: Relay strips `ondex` by re-encoding Signer 0's valid signature bytes
    // with current-only `IndexedSigCode::Ed25519Crt` (`ondex == None`).
    let stripped_indexer = IndexerBuilder::new()
        .with_code(IndexedSigCode::Ed25519Crt)
        .with_index(0)?
        .with_raw(genuine_sig0.raw().to_vec())?;
    let stripped_sig0 = Siger::new(stripped_indexer);
    assert_eq!(stripped_sig0.ondex(), None);
    assert!(matches!(
        coordinator.ingest_share(&rot_notice.coordinate, stripped_sig0),
        Err(MultisigError::PriorNextIndexMismatch)
    ));

    // Attack 2: Share claims `ondex == Some(1)` when committed at `prior_next_digests[0]`.
    let wrong_ondex_indexer = IndexerBuilder::new()
        .with_code(IndexedSigCode::Ed25519Big)
        .with_indices(0, 1)?
        .with_raw(genuine_sig0.raw().to_vec())?;
    let wrong_ondex_sig0 = Siger::new(wrong_ondex_indexer);
    assert_eq!(wrong_ondex_sig0.ondex(), Some(1));
    assert!(matches!(
        coordinator.ingest_share(&rot_notice.coordinate, wrong_ondex_sig0),
        Err(MultisigError::PriorNextIndexMismatch)
    ));

    // Neither rejected share occupied slot 0: Signer 0's genuine share now SUCCEEDS!
    verify_genuine_shares_complete_rotation(
        &mut coordinator,
        &rot_notice,
        &s1,
        genuine_sig0,
        &mut kel_stream,
    )
}

fn verify_genuine_shares_complete_rotation(
    coordinator: &mut MultisigCoordinator,
    rot_notice: &MultisigCoSignNotice,
    s1: &MultisigMemberSlot,
    genuine_sig0: Siger<'static>,
    kel_stream: &mut Vec<u8>,
) -> TestOutcome {
    assert_eq!(
        coordinator.ingest_share(&rot_notice.coordinate, genuine_sig0)?,
        MultisigProgress::AwaitingQuorum { accepted_count: 1 }
    );
    let genuine_sig1 = s1
        .next_pair
        .sign_indexed(&rot_notice.canonical_event_bytes, 1, Some(1))?;
    let MultisigProgress::QuorumMet { assembled_frame } =
        coordinator.ingest_share(&rot_notice.coordinate, genuine_sig1)?
    else {
        return Err("expected QuorumMet after genuine Signer 0 and Signer 1 shares".into());
    };
    kel_stream.extend_from_slice(assembled_frame.as_bytes());
    let kel1 = verifier().verify_kel_stream(kel_stream)?;
    assert_eq!(kel1.state().sn().value(), 1);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn multisig_m3_newly_added_uncommitted_rotation_participant_and_dual_threshold_quorum()
-> TestOutcome {
    let [s0, s1, s_new] = sorted_three_member_slots(b"msig-m3-new-member")?;
    // Genesis is 2-of-2 over `[s0, s1]` ONLY (`s_new` is NOT in `prior_next_digests`!).
    let (kel_stream0, kel0) =
        incept_two_of_n_multisig_kel(&[&s0, &s1], &SigningThreshold::Simple(2))?;
    let new_uncommitted_participant = MultisigParticipant {
        verifying_key: s_new.active_pair.verifying_key(),
        next_key_digest: s_new.next_pair.pre_rotation_commitment()?,
    };

    // Part A: 2-of-2 -> 3-of-3 rotation admitting `s_new` with `ondex == None`.
    verify_three_of_three_with_uncommitted_member(
        &kel_stream0,
        &kel0,
        &s0,
        &s1,
        &s_new,
        &new_uncommitted_participant,
    )?;

    // Part B: 2-of-2 (`nt = 2`) -> 2-of-3 (`kt = 2`) rotation where `kt` is met BEFORE `nt`!
    verify_dual_threshold_waits_for_nt(
        &kel_stream0,
        &kel0,
        &s0,
        &s1,
        &s_new,
        new_uncommitted_participant,
    )
}

fn verify_three_of_three_with_uncommitted_member(
    kel_stream0: &[u8],
    kel0: &VerifiedKel,
    s0: &MultisigMemberSlot,
    s1: &MultisigMemberSlot,
    s_new: &MultisigMemberSlot,
    new_participant: &MultisigParticipant,
) -> TestOutcome {
    let mut coordinator = MultisigCoordinator::new();
    let rot_notice = coordinator.propose_rotation(MultisigRotationSpec {
        prior_kel: kel0,
        new_participants: vec![
            s0.rotated_participant()?,
            s1.rotated_participant()?,
            new_participant.clone(),
        ],
        new_signing_threshold: SigningThreshold::Simple(3),
        new_next_threshold: SigningThreshold::Simple(3),
    })?;

    // Un-committed member falsely claiming `ondex = Some(0)` MUST be rejected.
    let bogus_dual_sig =
        s_new
            .active_pair
            .sign_indexed(&rot_notice.canonical_event_bytes, 2, Some(0))?;
    assert!(matches!(
        coordinator.ingest_share(&rot_notice.coordinate, bogus_dual_sig),
        Err(MultisigError::PriorNextIndexMismatch)
    ));

    // Un-committed member submitting `ondex == None` is ACCEPTED!
    let sig_new = s_new
        .active_pair
        .sign_indexed(&rot_notice.canonical_event_bytes, 2, None)?;
    assert_eq!(sig_new.ondex(), None);
    assert_eq!(
        coordinator.ingest_share(&rot_notice.coordinate, sig_new)?,
        MultisigProgress::AwaitingQuorum { accepted_count: 1 }
    );

    let sig0 = s0
        .next_pair
        .sign_indexed(&rot_notice.canonical_event_bytes, 0, Some(0))?;
    assert_eq!(
        coordinator.ingest_share(&rot_notice.coordinate, sig0)?,
        MultisigProgress::AwaitingQuorum { accepted_count: 2 }
    );
    let sig1 = s1
        .next_pair
        .sign_indexed(&rot_notice.canonical_event_bytes, 1, Some(1))?;
    let MultisigProgress::QuorumMet { assembled_frame } =
        coordinator.ingest_share(&rot_notice.coordinate, sig1)?
    else {
        return Err("expected QuorumMet on 3-of-3 rotation with uncommitted 3rd member".into());
    };
    let mut stream = kel_stream0.to_vec();
    stream.extend_from_slice(assembled_frame.as_bytes());
    let rotated = verifier().verify_kel_stream(&stream)?;
    assert_eq!(rotated.state().keys().len(), 3);
    Ok(())
}

fn verify_dual_threshold_waits_for_nt(
    kel_stream0: &[u8],
    kel0: &VerifiedKel,
    s0: &MultisigMemberSlot,
    s1: &MultisigMemberSlot,
    s_new: &MultisigMemberSlot,
    new_participant: MultisigParticipant,
) -> TestOutcome {
    let mut coordinator = MultisigCoordinator::new();
    let rot_notice = coordinator.propose_rotation(MultisigRotationSpec {
        prior_kel: kel0,
        new_participants: vec![
            s0.rotated_participant()?,
            s1.rotated_participant()?,
            new_participant,
        ],
        new_signing_threshold: SigningThreshold::Simple(2),
        new_next_threshold: SigningThreshold::Simple(2),
    })?;

    let sig0 = s0
        .next_pair
        .sign_indexed(&rot_notice.canonical_event_bytes, 0, Some(0))?;
    assert_eq!(
        coordinator.ingest_share(&rot_notice.coordinate, sig0)?,
        MultisigProgress::AwaitingQuorum { accepted_count: 1 }
    );

    // `sig_new` brings `kt` to 2-of-3 (satisfied!), while `nt` is still 1-of-2 (unsatisfied!).
    // Coordinator MUST remain in `AwaitingQuorum { accepted_count: 2 }` until `nt` is met!
    let sig_new = s_new
        .active_pair
        .sign_indexed(&rot_notice.canonical_event_bytes, 2, None)?;
    assert_eq!(
        coordinator.ingest_share(&rot_notice.coordinate, sig_new)?,
        MultisigProgress::AwaitingQuorum { accepted_count: 2 }
    );

    let sig1 = s1
        .next_pair
        .sign_indexed(&rot_notice.canonical_event_bytes, 1, Some(1))?;
    let MultisigProgress::QuorumMet { assembled_frame } =
        coordinator.ingest_share(&rot_notice.coordinate, sig1)?
    else {
        return Err("expected QuorumMet once 2nd pre-committed signer satisfies nt".into());
    };
    let mut stream = kel_stream0.to_vec();
    stream.extend_from_slice(assembled_frame.as_bytes());
    let rotated = verifier().verify_kel_stream(&stream)?;
    assert_eq!(rotated.state().sn().value(), 1);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn multisig_claude_m2_duplicity_withdraw_and_rotation_superseding_interaction() -> TestOutcome {
    let slots = sorted_three_member_slots(b"msig-claude-m2-duplicity")?;
    let (kel_stream0, kel0) = incept_two_of_n_multisig_kel(
        &[&slots[0], &slots[1], &slots[2]],
        &SigningThreshold::Simple(2),
    )?;

    let mut coord = MultisigCoordinator::new();
    let ixn_b = verify_concurrent_ixn_conflict_and_pre_quorum_withdraw(&mut coord, &kel0, &slots)?;
    verify_post_quorum_duplicity_and_withdraw_refusal(
        &mut coord,
        &kel_stream0,
        &kel0,
        &slots,
        &ixn_b,
    )?;
    verify_rotation_supersedes_unfinished_ixn(&kel_stream0, &kel0, &slots)
}

fn verify_concurrent_ixn_conflict_and_pre_quorum_withdraw(
    coord: &mut MultisigCoordinator,
    kel0: &VerifiedKel,
    slots: &[MultisigMemberSlot; 3],
) -> Result<MultisigCoSignNotice, Box<dyn Error>> {
    let seal_a = Seal::Digest {
        d: synthetic_said(b"claude-m2-ixn-a")?,
    };
    let seal_b = Seal::Digest {
        d: synthetic_said(b"claude-m2-ixn-b")?,
    };
    let ixn_a = coord.propose_interaction(kel0, vec![seal_a.clone()])?;
    assert!(matches!(
        coord.propose_interaction(kel0, vec![seal_a]),
        Err(MultisigError::UnknownOrDuplicateCeremony)
    ));
    assert!(matches!(
        coord.propose_interaction(kel0, vec![seal_b.clone()]),
        Err(MultisigError::ConflictingCeremony)
    ));

    let share_a0 = slots[0]
        .active_pair
        .sign_indexed(&ixn_a.canonical_event_bytes, 0, Some(0))?;
    assert_eq!(
        coord.ingest_share(&ixn_a.coordinate, share_a0)?,
        MultisigProgress::AwaitingQuorum { accepted_count: 1 }
    );
    coord.withdraw(&ixn_a.coordinate)?;
    assert!(matches!(
        coord.withdraw(&ixn_a.coordinate),
        Err(MultisigError::UnknownOrDuplicateCeremony)
    ));

    let ixn_b = coord.propose_interaction(kel0, vec![seal_b])?;
    assert_ne!(ixn_b.coordinate.said(), ixn_a.coordinate.said());
    let late_share_a1 =
        slots[1]
            .active_pair
            .sign_indexed(&ixn_a.canonical_event_bytes, 1, Some(1))?;
    assert!(matches!(
        coord.ingest_share(&ixn_a.coordinate, late_share_a1),
        Err(MultisigError::UnknownOrDuplicateCeremony)
    ));
    Ok(ixn_b)
}

fn verify_post_quorum_duplicity_and_withdraw_refusal(
    coord: &mut MultisigCoordinator,
    kel_stream0: &[u8],
    kel0: &VerifiedKel,
    slots: &[MultisigMemberSlot; 3],
    ixn_b: &MultisigCoSignNotice,
) -> TestOutcome {
    let share_b0 = slots[0]
        .active_pair
        .sign_indexed(&ixn_b.canonical_event_bytes, 0, Some(0))?;
    let share_b1 = slots[1]
        .active_pair
        .sign_indexed(&ixn_b.canonical_event_bytes, 1, Some(1))?;
    let _ = coord.ingest_share(&ixn_b.coordinate, share_b0)?;
    let MultisigProgress::QuorumMet { assembled_frame } =
        coord.ingest_share(&ixn_b.coordinate, share_b1)?
    else {
        return Err("expected QuorumMet on ixn_b at sn=1".into());
    };
    let mut stream = kel_stream0.to_vec();
    stream.extend_from_slice(assembled_frame.as_bytes());
    let kel1 = verifier().verify_kel_stream(&stream)?;
    assert_eq!(kel1.state().sn().value(), 1);

    let seal_a = Seal::Digest {
        d: synthetic_said(b"claude-m2-ixn-a")?,
    };
    assert!(matches!(
        coord.propose_interaction(kel0, vec![seal_a]),
        Err(MultisigError::ConflictingCeremony)
    ));
    let conflicting_rot = coord.propose_rotation(MultisigRotationSpec {
        prior_kel: kel0,
        new_participants: vec![
            slots[0].rotated_participant()?,
            slots[1].rotated_participant()?,
            slots[2].rotated_participant()?,
        ],
        new_signing_threshold: SigningThreshold::Simple(2),
        new_next_threshold: SigningThreshold::Simple(2),
    });
    assert!(matches!(
        conflicting_rot,
        Err(MultisigError::ConflictingCeremony)
    ));
    assert!(matches!(
        coord.withdraw(&ixn_b.coordinate),
        Err(MultisigError::ConflictingCeremony)
    ));
    Ok(())
}

fn verify_rotation_supersedes_unfinished_ixn(
    kel_stream0: &[u8],
    kel0: &VerifiedKel,
    slots: &[MultisigMemberSlot; 3],
) -> TestOutcome {
    let mut coord = MultisigCoordinator::new();
    let unfinished_ixn = coord.propose_interaction(
        kel0,
        vec![Seal::Digest {
            d: synthetic_said(b"claude-m2-unfinished-ixn")?,
        }],
    )?;
    let partial_ixn_share =
        slots[0]
            .active_pair
            .sign_indexed(&unfinished_ixn.canonical_event_bytes, 0, Some(0))?;
    assert_eq!(
        coord.ingest_share(&unfinished_ixn.coordinate, partial_ixn_share)?,
        MultisigProgress::AwaitingQuorum { accepted_count: 1 }
    );

    let rot_notice = coord.propose_rotation(MultisigRotationSpec {
        prior_kel: kel0,
        new_participants: vec![
            slots[0].rotated_participant()?,
            slots[1].rotated_participant()?,
            slots[2].rotated_participant()?,
        ],
        new_signing_threshold: SigningThreshold::Simple(2),
        new_next_threshold: SigningThreshold::Simple(2),
    })?;
    let evicted_ixn_share =
        slots[1]
            .active_pair
            .sign_indexed(&unfinished_ixn.canonical_event_bytes, 1, Some(1))?;
    assert!(matches!(
        coord.ingest_share(&unfinished_ixn.coordinate, evicted_ixn_share),
        Err(MultisigError::UnknownOrDuplicateCeremony)
    ));
    assert!(matches!(
        coord.propose_interaction(
            kel0,
            vec![Seal::Digest {
                d: synthetic_said(b"claude-m2-ixn-after-rot")?,
            }],
        ),
        Err(MultisigError::ConflictingCeremony)
    ));

    complete_superseding_rotation(&mut coord, &rot_notice, slots, kel_stream0)
}

fn complete_superseding_rotation(
    coord: &mut MultisigCoordinator,
    rot_notice: &MultisigCoSignNotice,
    slots: &[MultisigMemberSlot; 3],
    kel_stream0: &[u8],
) -> TestOutcome {
    let rot_s0 = slots[0]
        .next_pair
        .sign_indexed(&rot_notice.canonical_event_bytes, 0, Some(0))?;
    let rot_s1 = slots[1]
        .next_pair
        .sign_indexed(&rot_notice.canonical_event_bytes, 1, Some(1))?;
    let _ = coord.ingest_share(&rot_notice.coordinate, rot_s0)?;
    let MultisigProgress::QuorumMet { assembled_frame } =
        coord.ingest_share(&rot_notice.coordinate, rot_s1)?
    else {
        return Err("expected QuorumMet on superseding rotation".into());
    };
    let mut stream = kel_stream0.to_vec();
    stream.extend_from_slice(assembled_frame.as_bytes());
    let rotated = verifier().verify_kel_stream(&stream)?;
    assert_eq!(rotated.state().sn().value(), 1);
    Ok(())
}

// ============================================================================
// 4. `derive_did_webs_artifacts` -> `Verifier::verify_did_webs_bundle` Round-Trip
// ============================================================================

struct DidWebsBundleFixture {
    did_uri: DidWebsUri,
    active_kel: VerifiedKel,
    active_frames: Vec<Vec<u8>>,
    deactivated_kel: VerifiedKel,
    deactivated_frames: Vec<Vec<u8>>,
}

fn identifier_to_qb64(aid: &Identifier<'_>) -> String {
    match aid {
        Identifier::Basic(basic) => basic.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

fn make_did_webs_uri_for_aid(aid: &Identifier<'_>) -> Result<DidWebsUri, Box<dyn Error>> {
    let aid_qb64 = identifier_to_qb64(aid);
    let raw_uri = format!("did:webs:id.selo.example%3A8443:controllers:{aid_qb64}");
    let parsed = DidWebsUri::parse_with_policy(&raw_uri, DidWebsPathPolicy::PathRequired)?;
    assert_eq!(parsed.host(), "id.selo.example");
    assert_eq!(parsed.port(), Some(8443));
    assert_eq!(parsed.aid(), aid);
    Ok(parsed)
}

fn build_designated_aliases_acdc(
    issuer: &Identifier<'static>,
    registry_said: &Said<'static>,
    did_uri: &DidWebsUri,
) -> Result<SerializedAcdc, Box<dyn Error>> {
    let schema_said = parse_said_str(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?;
    let secondary_alias = format!(
        "did:webs:mirror.selo.example:identities:{}",
        identifier_to_qb64(did_uri.aid())
    );
    let attrs = format!(
        "{{\"dt\":\"2026-04-01T09:00:00.000000+00:00\",\"ids\":[\"{}\",\"{secondary_alias}\"]}}",
        did_uri.as_str()
    );
    let acdc = AcdcBuilder::with_schema_said(issuer.clone(), schema_said)
        .registry(registry_said.clone())
        .untargeted_attributes(&attrs)?
        .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
        .build()?;
    Ok(acdc)
}

fn build_single_sig_did_webs_fixture(
    algorithm: KeyAlgorithm,
    tag: &[u8],
) -> Result<DidWebsBundleFixture, Box<dyn Error>> {
    let mut node = IssuedControllerNode::incept_with_algorithm(algorithm, tag)?;
    let aid_id = node.identifier();
    let did_uri = make_did_webs_uri_for_aid(&aid_id)?;

    let vcp_ser = RegistryInceptionBuilder::new(aid_id.clone(), salt128_nonce(tag)?)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let vcp_tel = TelEvent::deserialize(vcp_ser.as_bytes(), json_limits())?;
    let staged_vcp = stage_v1_tel_event(&mut node.ledger, &node.custody, &node.kel, &vcp_tel)?;
    node.commit_interaction(&staged_vcp.anchored_interaction.interaction_frame)?;

    let alias_acdc = build_designated_aliases_acdc(&aid_id, vcp_ser.said(), &did_uri)?;
    let iss_ser =
        IssueBuilder::new(alias_acdc.said().clone(), vcp_ser.said().clone(), DT_ISS).build()?;
    let iss_tel = TelEvent::deserialize(iss_ser.as_bytes(), json_limits())?;
    let staged_iss = stage_v1_tel_event(&mut node.ledger, &node.custody, &node.kel, &iss_tel)?;
    node.commit_interaction(&staged_iss.anchored_interaction.interaction_frame)?;

    let active_kel = node.kel.clone();
    let mut active_frames = node.event_frames.clone();
    active_frames.push(staged_vcp.tel_frame.as_bytes().to_vec());
    active_frames.push(staged_iss.tel_frame.as_bytes().to_vec());
    active_frames.push(alias_acdc.as_bytes().to_vec());

    // Null-rotate (`next_keys = []`, `next_threshold = Simple(0)`) at `sn = 3` to deactivate.
    let null_rot = RotationBuilder::new()
        .prefix(aid_id)
        .prior_event_said(active_kel.state().latest_said().clone().into_static())
        .keys(vec![node.next_pair_copy.verifying_key()])
        .prior_witnesses(Vec::new())
        .sn(3)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(Vec::new())
        .next_threshold(SigningThreshold::Simple(0))
        .build()?;
    let rot_sig = node
        .next_pair_copy
        .sign_indexed(null_rot.as_bytes(), 0, Some(0))?;
    let null_rot_bytes = null_rot.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&rot_sig))?,
        None,
    )?;
    let mut deactivated_stream = node.kel_stream;
    deactivated_stream.extend_from_slice(&null_rot_bytes);
    let deactivated_kel = verifier().verify_kel_stream(&deactivated_stream)?;

    let mut deactivated_frames = node.event_frames;
    deactivated_frames.push(null_rot_bytes);
    deactivated_frames.push(staged_vcp.tel_frame.as_bytes().to_vec());
    deactivated_frames.push(staged_iss.tel_frame.as_bytes().to_vec());
    deactivated_frames.push(alias_acdc.as_bytes().to_vec());

    Ok(DidWebsBundleFixture {
        did_uri,
        active_kel,
        active_frames,
        deactivated_kel,
        deactivated_frames,
    })
}

fn sign_two_member_tel_v1(
    tel_ser: &SerializedEvent,
    slots: &[MultisigMemberSlot; 3],
    anchor_sn: u128,
    anchor_said: &Said<'static>,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let s0 = slots[0]
        .active_pair
        .sign_indexed(tel_ser.as_bytes(), 0, Some(0))?;
    let s1 = slots[1]
        .active_pair
        .sign_indexed(tel_ser.as_bytes(), 1, Some(1))?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(&[s0, s1])?;
    let src = TelSource::new(Number::new(anchor_sn), anchor_said.clone());
    Ok(tel_ser.frame_tel_v1(Some(&sigs), Some(&src), None)?)
}

fn commit_multisig_ixn(
    coordinator: &mut MultisigCoordinator,
    kel: &VerifiedKel,
    slots: &[MultisigMemberSlot; 3],
    seal: Seal<'static>,
) -> Result<(Vec<u8>, Said<'static>), Box<dyn Error>> {
    let notice = coordinator.propose_interaction(kel, vec![seal])?;
    let s0 = slots[0]
        .active_pair
        .sign_indexed(&notice.canonical_event_bytes, 0, Some(0))?;
    let s1 = slots[1]
        .active_pair
        .sign_indexed(&notice.canonical_event_bytes, 1, Some(1))?;
    let _ = coordinator.ingest_share(&notice.coordinate, s0)?;
    let MultisigProgress::QuorumMet { assembled_frame } =
        coordinator.ingest_share(&notice.coordinate, s1)?
    else {
        return Err("expected QuorumMet on 2-signer multisig ixn".into());
    };
    Ok((
        assembled_frame.as_bytes().to_vec(),
        notice.coordinate.said().clone(),
    ))
}

fn build_multisig_did_webs_fixture(
    threshold: &SigningThreshold,
    tag: &[u8],
) -> Result<DidWebsBundleFixture, Box<dyn Error>> {
    let slots = sorted_three_member_slots(tag)?;
    let (mut kel_stream, kel0) =
        incept_two_of_n_multisig_kel(&[&slots[0], &slots[1], &slots[2]], threshold)?;
    let icp_bytes = kel_stream.clone();
    let aid_id = kel0.state().prefix().clone().into_static();
    let did_uri = make_did_webs_uri_for_aid(&aid_id)?;
    let mut coordinator = MultisigCoordinator::new();

    let vcp_ser = RegistryInceptionBuilder::new(aid_id.clone(), salt128_nonce(tag)?)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let (ixn1_bytes, ixn1_said) = commit_multisig_ixn(
        &mut coordinator,
        &kel0,
        &slots,
        Seal::Event {
            i: Identifier::SelfAddressing(vcp_ser.said().clone()),
            s: Number::new(0),
            d: vcp_ser.said().clone(),
        },
    )?;
    kel_stream.extend_from_slice(&ixn1_bytes);
    let kel1 = verifier().verify_kel_stream(&kel_stream)?;
    let vcp_tel_bytes = sign_two_member_tel_v1(&vcp_ser, &slots, 1, &ixn1_said)?;

    let alias_acdc = build_designated_aliases_acdc(&aid_id, vcp_ser.said(), &did_uri)?;
    let iss_ser =
        IssueBuilder::new(alias_acdc.said().clone(), vcp_ser.said().clone(), DT_ISS).build()?;
    let (ixn2_bytes, ixn2_said) = commit_multisig_ixn(
        &mut coordinator,
        &kel1,
        &slots,
        Seal::Event {
            i: Identifier::SelfAddressing(alias_acdc.said().clone()),
            s: Number::new(0),
            d: iss_ser.said().clone(),
        },
    )?;
    kel_stream.extend_from_slice(&ixn2_bytes);
    let active_kel = verifier().verify_kel_stream(&kel_stream)?;
    let iss_tel_bytes = sign_two_member_tel_v1(&iss_ser, &slots, 2, &ixn2_said)?;

    let active_frames = vec![
        icp_bytes.clone(),
        ixn1_bytes.clone(),
        ixn2_bytes.clone(),
        vcp_tel_bytes.clone(),
        iss_tel_bytes.clone(),
        alias_acdc.as_bytes().to_vec(),
    ];

    // Null-rotate the 2-of-3 multisig KEL at `sn = 3` (`next_keys = []`, `next_threshold = Simple(0)`).
    let null_rot = RotationBuilder::new()
        .prefix(aid_id)
        .prior_event_said(active_kel.state().latest_said().clone().into_static())
        .keys(vec![
            slots[0].next_pair.verifying_key(),
            slots[1].next_pair.verifying_key(),
            slots[2].next_pair.verifying_key(),
        ])
        .prior_witnesses(Vec::new())
        .sn(3)
        .threshold(threshold.clone())
        .next_keys(Vec::new())
        .next_threshold(SigningThreshold::Simple(0))
        .build()?;
    let r0 = slots[0]
        .next_pair
        .sign_indexed(null_rot.as_bytes(), 0, Some(0))?;
    let r1 = slots[1]
        .next_pair
        .sign_indexed(null_rot.as_bytes(), 1, Some(1))?;
    let null_rot_bytes = null_rot.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(&[r0, r1])?,
        None,
    )?;
    kel_stream.extend_from_slice(&null_rot_bytes);
    let deactivated_kel = verifier().verify_kel_stream(&kel_stream)?;
    let deactivated_frames = vec![
        icp_bytes,
        ixn1_bytes,
        ixn2_bytes,
        null_rot_bytes,
        vcp_tel_bytes,
        iss_tel_bytes,
        alias_acdc.as_bytes().to_vec(),
    ];

    Ok(DidWebsBundleFixture {
        did_uri,
        active_kel,
        active_frames,
        deactivated_kel,
        deactivated_frames,
    })
}

fn verify_did_webs_round_trip(
    did_uri: &DidWebsUri,
    kel: &VerifiedKel,
    owned_frames: &[Vec<u8>],
    expected_lifecycle: DidLifecycleStatus,
) -> TestOutcome {
    let frame_refs: Vec<&[u8]> = owned_frames.iter().map(Vec::as_slice).collect();
    let services = [DidServiceEndpoint {
        id_fragment: String::from("relay"),
        service_type: String::from("SeloRelayMessaging"),
        service_endpoint: String::from("https://relay.selo.example/v1/inbox"),
    }];
    let DerivedDidWebsArtifacts {
        did_json,
        resolution_envelope_json,
        keri_cesr,
        metadata,
    } = derive_did_webs_artifacts(did_uri, kel, &frame_refs, &services, None)?;
    assert_eq!(metadata.lifecycle, expected_lifecycle);
    assert_ne!(keri_cesr.as_slice(), b"");

    let verified_bare = verifier().verify_did_webs_bundle(did_uri, &did_json, &frame_refs, None)?;
    let verified_envelope =
        verifier().verify_did_webs_bundle(did_uri, &resolution_envelope_json, &frame_refs, None)?;
    assert_eq!(verified_bare.lifecycle, expected_lifecycle);
    assert_eq!(verified_bare.version_sn, kel.state().sn().value());
    assert_eq!(verified_bare, verified_envelope);
    Ok(())
}

fn verify_did_webs_fixture_both_lifecycles(fixture: &DidWebsBundleFixture) -> TestOutcome {
    verify_did_webs_round_trip(
        &fixture.did_uri,
        &fixture.active_kel,
        &fixture.active_frames,
        DidLifecycleStatus::Active,
    )?;
    verify_did_webs_round_trip(
        &fixture.did_uri,
        &fixture.deactivated_kel,
        &fixture.deactivated_frames,
        DidLifecycleStatus::Deactivated,
    )
}

#[test]
#[cfg_attr(miri, ignore)]
fn did_webs_single_sig_ed25519_p256_mldsa65_active_and_deactivated_round_trip() -> TestOutcome {
    let ed_fixture = build_single_sig_did_webs_fixture(KeyAlgorithm::Ed25519, b"did-webs-ed25519")?;
    verify_did_webs_fixture_both_lifecycles(&ed_fixture)?;

    let p256_fixture =
        build_single_sig_did_webs_fixture(KeyAlgorithm::Secp256r1, b"did-webs-secp256r1")?;
    verify_did_webs_fixture_both_lifecycles(&p256_fixture)?;

    let mldsa_fixture =
        build_single_sig_did_webs_fixture(KeyAlgorithm::MlDsa65, b"did-webs-mldsa65")?;
    verify_did_webs_fixture_both_lifecycles(&mldsa_fixture)
}

#[test]
#[cfg_attr(miri, ignore)]
fn did_webs_multisig_simple_and_weighted_active_and_deactivated_round_trip() -> TestOutcome {
    let simple_fixture =
        build_multisig_did_webs_fixture(&SigningThreshold::Simple(2), b"did-webs-msig-simple")?;
    verify_did_webs_fixture_both_lifecycles(&simple_fixture)?;

    let weighted_threshold = single_clause_half_half_one()?;
    let weighted_fixture =
        build_multisig_did_webs_fixture(&weighted_threshold, b"did-webs-msig-weighted")?;
    verify_did_webs_fixture_both_lifecycles(&weighted_fixture)
}

#[test]
#[cfg_attr(miri, ignore)]
fn did_webs_rejects_missing_or_revoked_designated_aliases_multiclause_and_slh_dsa() -> TestOutcome {
    verify_did_webs_missing_and_revoked_aliases_rejected()?;
    verify_did_webs_multiclause_weighted_rejected()?;
    verify_did_webs_slh_dsa_rejected()
}

fn verify_did_webs_missing_and_revoked_aliases_rejected() -> TestOutcome {
    let mut node =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"did-webs-revoked")?;
    let aid_id = node.identifier();
    let did_uri = make_did_webs_uri_for_aid(&aid_id)?;

    // 1. Missing DesignatedAliases ACDC -> MissingOrRevokedDesignatedAliases.
    let kel_only_refs: Vec<&[u8]> = node.event_frames.iter().map(Vec::as_slice).collect();
    assert!(matches!(
        derive_did_webs_artifacts(&did_uri, &node.kel, &kel_only_refs, &[], None),
        Err(DidWebsDeriveError::MissingOrRevokedDesignatedAliases)
    ));

    // 2. Mint, issue, verify once, then TEL-revoke DesignatedAliases -> MissingOrRevokedDesignatedAliases.
    let vcp_ser =
        RegistryInceptionBuilder::new(aid_id.clone(), salt128_nonce(b"did-webs-rev-vcp")?)
            .config(vec![ConfigTrait::NoBackers])
            .build()?;
    let vcp_tel = TelEvent::deserialize(vcp_ser.as_bytes(), json_limits())?;
    let staged_vcp = stage_v1_tel_event(&mut node.ledger, &node.custody, &node.kel, &vcp_tel)?;
    node.commit_interaction(&staged_vcp.anchored_interaction.interaction_frame)?;

    let alias_acdc = build_designated_aliases_acdc(&aid_id, vcp_ser.said(), &did_uri)?;
    let iss_ser =
        IssueBuilder::new(alias_acdc.said().clone(), vcp_ser.said().clone(), DT_ISS).build()?;
    let iss_tel = TelEvent::deserialize(iss_ser.as_bytes(), json_limits())?;
    let staged_iss = stage_v1_tel_event(&mut node.ledger, &node.custody, &node.kel, &iss_tel)?;
    node.commit_interaction(&staged_iss.anchored_interaction.interaction_frame)?;

    let pre_rev_frames = [
        node.event_frames[0].as_slice(),
        node.event_frames[1].as_slice(),
        node.event_frames[2].as_slice(),
        staged_vcp.tel_frame.as_bytes(),
        staged_iss.tel_frame.as_bytes(),
        alias_acdc.as_bytes(),
    ];
    let pre_rev_artifacts =
        derive_did_webs_artifacts(&did_uri, &node.kel, &pre_rev_frames, &[], None)?;

    let rev_ser = RevokeBuilder::new(
        alias_acdc.said().clone(),
        vcp_ser.said().clone(),
        iss_ser.said().clone(),
        DT_REV,
    )
    .build()?;
    let rev_tel = TelEvent::deserialize(rev_ser.as_bytes(), json_limits())?;
    let staged_rev = stage_v1_tel_event(&mut node.ledger, &node.custody, &node.kel, &rev_tel)?;
    node.commit_interaction(&staged_rev.anchored_interaction.interaction_frame)?;

    verify_revoked_aliases_rejected_by_derive_and_verify(
        &did_uri,
        &node,
        &pre_rev_artifacts.did_json,
        &staged_vcp.tel_frame,
        &staged_iss.tel_frame,
        &staged_rev.tel_frame,
        alias_acdc.as_bytes(),
    );
    Ok(())
}

fn verify_revoked_aliases_rejected_by_derive_and_verify(
    did_uri: &DidWebsUri,
    node: &IssuedControllerNode,
    stale_did_json: &[u8],
    vcp_frame: &CesrFrame,
    iss_frame: &CesrFrame,
    rev_frame: &CesrFrame,
    alias_acdc_bytes: &[u8],
) {
    let mut post_rev_frames: Vec<&[u8]> = node.event_frames.iter().map(Vec::as_slice).collect();
    post_rev_frames.push(vcp_frame.as_bytes());
    post_rev_frames.push(iss_frame.as_bytes());
    post_rev_frames.push(rev_frame.as_bytes());
    post_rev_frames.push(alias_acdc_bytes);

    assert!(matches!(
        derive_did_webs_artifacts(did_uri, &node.kel, &post_rev_frames, &[], None),
        Err(DidWebsDeriveError::MissingOrRevokedDesignatedAliases)
    ));
    assert!(matches!(
        verifier().verify_did_webs_bundle(did_uri, stale_did_json, &post_rev_frames, None),
        Err(DidWebsVerifyError::MissingOrRevokedDesignatedAliases)
    ));
}

fn verify_did_webs_multiclause_weighted_rejected() -> TestOutcome {
    let slots = sorted_three_member_slots(b"did-webs-multiclause")?;
    let half = Weight::new(1, 2)?;
    // Two clauses across 3 keys: clause 0 covers slots 0..2 (`[1/2, 1/2]`), clause 1 covers slot 2 (`[1]`).
    let two_clause = SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![
        vec![half, half],
        vec![Weight::ONE],
    ])?);
    let mut coordinator = MultisigCoordinator::new();
    let icp_notice = coordinator.propose_inception(MultisigInceptionSpec {
        participants: vec![
            slots[0].participant.clone(),
            slots[1].participant.clone(),
            slots[2].participant.clone(),
        ],
        signing_threshold: two_clause.clone(),
        next_threshold: two_clause,
        witnesses: Vec::new(),
        witness_threshold: 0,
        delegator: None,
    })?;
    let s0 = slots[0]
        .active_pair
        .sign_indexed(&icp_notice.canonical_event_bytes, 0, Some(0))?;
    let s1 = slots[1]
        .active_pair
        .sign_indexed(&icp_notice.canonical_event_bytes, 1, Some(1))?;
    let s2 = slots[2]
        .active_pair
        .sign_indexed(&icp_notice.canonical_event_bytes, 2, Some(2))?;
    let _ = coordinator.ingest_share(&icp_notice.coordinate, s0)?;
    let _ = coordinator.ingest_share(&icp_notice.coordinate, s1)?;
    let MultisigProgress::QuorumMet {
        assembled_frame: icp_frame,
    } = coordinator.ingest_share(&icp_notice.coordinate, s2)?
    else {
        return Err("expected QuorumMet when all 3 signers satisfy 2-clause threshold".into());
    };

    verify_multiclause_kel_rejected_with_valid_aliases(&icp_frame, &slots)
}

fn verify_multiclause_kel_rejected_with_valid_aliases(
    icp_frame: &CesrFrame,
    slots: &[MultisigMemberSlot; 3],
) -> TestOutcome {
    let mut stream = icp_frame.as_bytes().to_vec();
    let kel0 = verifier().verify_kel_stream(&stream)?;
    let aid_id = kel0.state().prefix().clone().into_static();
    let did_uri = make_did_webs_uri_for_aid(&aid_id)?;
    let mut coordinator = MultisigCoordinator::new();

    let vcp_ser = RegistryInceptionBuilder::new(aid_id.clone(), salt128_nonce(b"mc-vcp")?)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let ixn1 = commit_all_three_multisig_ixn(
        &mut coordinator,
        &kel0,
        slots,
        Seal::Event {
            i: Identifier::SelfAddressing(vcp_ser.said().clone()),
            s: Number::new(0),
            d: vcp_ser.said().clone(),
        },
    )?;
    stream.extend_from_slice(&ixn1.0);
    let kel1 = verifier().verify_kel_stream(&stream)?;
    let vcp_tel = sign_three_member_tel_v1(&vcp_ser, slots, 1, &ixn1.1)?;

    let alias_acdc = build_designated_aliases_acdc(&aid_id, vcp_ser.said(), &did_uri)?;
    let iss_ser =
        IssueBuilder::new(alias_acdc.said().clone(), vcp_ser.said().clone(), DT_ISS).build()?;
    let ixn2 = commit_all_three_multisig_ixn(
        &mut coordinator,
        &kel1,
        slots,
        Seal::Event {
            i: Identifier::SelfAddressing(alias_acdc.said().clone()),
            s: Number::new(0),
            d: iss_ser.said().clone(),
        },
    )?;
    stream.extend_from_slice(&ixn2.0);
    let kel2 = verifier().verify_kel_stream(&stream)?;
    let iss_tel = sign_three_member_tel_v1(&iss_ser, slots, 2, &ixn2.1)?;

    let frames: [&[u8]; 6] = [
        icp_frame.as_bytes(),
        &ixn1.0,
        &ixn2.0,
        &vcp_tel,
        &iss_tel,
        alias_acdc.as_bytes(),
    ];
    assert!(matches!(
        derive_did_webs_artifacts(&did_uri, &kel2, &frames, &[], None),
        Err(DidWebsDeriveError::MultiClauseWeightedThresholdUnsupported)
    ));
    Ok(())
}

fn commit_all_three_multisig_ixn(
    coordinator: &mut MultisigCoordinator,
    kel: &VerifiedKel,
    slots: &[MultisigMemberSlot; 3],
    seal: Seal<'static>,
) -> Result<(Vec<u8>, Said<'static>), Box<dyn Error>> {
    let notice = coordinator.propose_interaction(kel, vec![seal])?;
    for idx in 0u32..2u32 {
        let slot_idx = usize::try_from(idx)?;
        let sig = slots[slot_idx].active_pair.sign_indexed(
            &notice.canonical_event_bytes,
            idx,
            Some(idx),
        )?;
        let _ = coordinator.ingest_share(&notice.coordinate, sig)?;
    }
    let sig2 = slots[2]
        .active_pair
        .sign_indexed(&notice.canonical_event_bytes, 2, Some(2))?;
    let MultisigProgress::QuorumMet { assembled_frame } =
        coordinator.ingest_share(&notice.coordinate, sig2)?
    else {
        return Err("expected QuorumMet on 3-signer multiclause ixn".into());
    };
    Ok((
        assembled_frame.as_bytes().to_vec(),
        notice.coordinate.said().clone(),
    ))
}

fn sign_three_member_tel_v1(
    tel_ser: &SerializedEvent,
    slots: &[MultisigMemberSlot; 3],
    anchor_sn: u128,
    anchor_said: &Said<'static>,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let s0 = slots[0]
        .active_pair
        .sign_indexed(tel_ser.as_bytes(), 0, Some(0))?;
    let s1 = slots[1]
        .active_pair
        .sign_indexed(tel_ser.as_bytes(), 1, Some(1))?;
    let s2 = slots[2]
        .active_pair
        .sign_indexed(tel_ser.as_bytes(), 2, Some(2))?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(&[s0, s1, s2])?;
    let src = TelSource::new(Number::new(anchor_sn), anchor_said.clone());
    Ok(tel_ser.frame_tel_v1(Some(&sigs), Some(&src), None)?)
}

fn verify_did_webs_slh_dsa_rejected() -> TestOutcome {
    let fixture =
        build_single_sig_did_webs_fixture(KeyAlgorithm::SlhDsaShake128s, b"did-webs-slh-dsa-128s")?;
    let frame_refs: Vec<&[u8]> = fixture.active_frames.iter().map(Vec::as_slice).collect();
    assert!(matches!(
        derive_did_webs_artifacts(
            &fixture.did_uri,
            &fixture.active_kel,
            &frame_refs,
            &[],
            None
        ),
        Err(DidWebsDeriveError::UnsupportedJwkAlgorithm(_))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn did_webs_agy_h2_bup_blindable_designated_aliases_private_round_trip() -> TestOutcome {
    let mut node =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"did-webs-agy-h2")?;
    let aid_id = node.identifier();
    let did_uri = make_did_webs_uri_for_aid(&aid_id)?;

    let rip = BlindableRegistryInceptionBuilder::new(
        aid_id.clone(),
        salt128_nonce(b"agy-h2-rip")?,
        DT_ISS,
    )
    .build()?;
    let private_attrs = format!(
        r#"{{"dt":"2026-04-01T09:00:00.000000+00:00","ids":["{}"]}}"#,
        did_uri.as_str()
    );
    let private_alias = AcdcBuilder::with_schema_said(
        aid_id,
        parse_said_str(DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID)?,
    )
    .nonce(salt128_nonce(b"agy-h2-top-nonce")?)
    .subject_nonce(salt128_nonce(b"agy-h2-sub-nonce")?)
    .registry(rip.said().clone())
    .untargeted_attributes(&private_attrs)?
    .rules_json(DESIGNATED_ALIASES_PRIVATE_RULES_JSON)?
    .build()?;

    let staged = stage_bup_private_alias_issuance(&mut node, &rip, &private_alias)?;
    node.commit_interaction(&staged.anchored_interaction.interaction_frame)?;

    let frames = [
        node.event_frames[0].as_slice(),
        node.event_frames[1].as_slice(),
        staged.tel_frames[0].as_bytes(),
        staged.tel_frames[1].as_bytes(),
        private_alias.as_bytes(),
    ];
    let derived = derive_did_webs_artifacts(&did_uri, &node.kel, &frames, &[], None)?;
    assert_eq!(derived.metadata.lifecycle, DidLifecycleStatus::Active);
    let verified_bare =
        verifier().verify_did_webs_bundle(&did_uri, &derived.did_json, &frames, None)?;
    let verified_env = verifier().verify_did_webs_bundle(
        &did_uri,
        &derived.resolution_envelope_json,
        &frames,
        None,
    )?;
    assert_eq!(verified_bare, verified_env);
    assert_eq!(verified_bare.authorized_aliases, vec![did_uri.as_str()]);
    Ok(())
}

fn stage_bup_private_alias_issuance(
    node: &mut IssuedControllerNode,
    rip: &SerializedBlindableEvent,
    private_alias: &SerializedAcdc,
) -> Result<StagedBlindableTelBatch, Box<dyn Error>> {
    let bup_uuid = salt256_nonce(b"agy-h2-bup-uuid")?;
    let blid_block = BlidAttributeBlock {
        uuid: bup_uuid.clone(),
        disclosure: TransactionDisclosure {
            acdc: Some(private_alias.said().clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        binding: None,
    };
    let bup_blid = blid_block.blid(DigestCode::Blake3_256)?;
    let bup = BlindedStateUpdateBuilder::new(
        rip.said().clone(),
        1,
        rip.said().clone(),
        DT_ISS,
        bup_blid.clone(),
    )
    .build()?;
    let quad = BlindedStateQuadruple {
        blid: bup_blid.as_matter().clone(),
        uuid: bup_uuid,
        acdc: said_to_noncer(private_alias.said())?,
        state: Labeler::from_text("issued")?,
    };
    let quads = BlindedStateQuadruples::from_quadruples(core::slice::from_ref(&quad))?;
    let batch = [
        BlindableTelBatchItem {
            event: rip,
            blinded: None,
            bound: None,
        },
        BlindableTelBatchItem {
            event: &bup,
            blinded: Some(&quads),
            bound: None,
        },
    ];
    Ok(stage_blindable_tel_batch(
        &mut node.ledger,
        &node.custody,
        &node.kel,
        &batch,
    )?)
}

#[test]
#[cfg_attr(miri, ignore)]
fn did_webs_guards_weighted_lcm_non_rotatable_sn0_equivalent_id_and_service_validation()
-> TestOutcome {
    verify_weighted_half_third_sixth_golden_did_json()?;
    verify_permanent_non_rotatable_sn0_active_did_json()?;
    verify_multi_alias_equivalent_id_filtering_and_service_rejections()
}

fn verify_weighted_half_third_sixth_golden_did_json() -> TestOutcome {
    let slots = sorted_three_member_slots(b"did-webs-weighted-lcm6")?;
    let threshold = SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![vec![
        Weight::new(1, 2)?,
        Weight::new(1, 3)?,
        Weight::new(1, 6)?,
    ]])?);
    let mut coordinator = MultisigCoordinator::new();
    let icp_notice = coordinator.propose_inception(MultisigInceptionSpec {
        participants: vec![
            slots[0].participant.clone(),
            slots[1].participant.clone(),
            slots[2].participant.clone(),
        ],
        signing_threshold: threshold.clone(),
        next_threshold: threshold,
        witnesses: Vec::new(),
        witness_threshold: 0,
        delegator: None,
    })?;
    let icp_frame = assemble_three_signer_frame(&mut coordinator, &icp_notice, &slots)?;
    assert_weighted_lcm_six_did_document(&icp_frame, &slots)
}

fn assemble_three_signer_frame(
    coordinator: &mut MultisigCoordinator,
    notice: &MultisigCoSignNotice,
    slots: &[MultisigMemberSlot; 3],
) -> Result<CesrFrame, Box<dyn Error>> {
    let s0 = slots[0]
        .active_pair
        .sign_indexed(&notice.canonical_event_bytes, 0, Some(0))?;
    let s1 = slots[1]
        .active_pair
        .sign_indexed(&notice.canonical_event_bytes, 1, Some(1))?;
    let s2 = slots[2]
        .active_pair
        .sign_indexed(&notice.canonical_event_bytes, 2, Some(2))?;
    let _ = coordinator.ingest_share(&notice.coordinate, s0)?;
    let _ = coordinator.ingest_share(&notice.coordinate, s1)?;
    let MultisigProgress::QuorumMet { assembled_frame } =
        coordinator.ingest_share(&notice.coordinate, s2)?
    else {
        return Err("expected QuorumMet when all 3 weighted signers contribute".into());
    };
    Ok(assembled_frame)
}

fn assert_weighted_lcm_six_did_document(
    icp_frame: &CesrFrame,
    slots: &[MultisigMemberSlot; 3],
) -> TestOutcome {
    let mut stream = icp_frame.as_bytes().to_vec();
    let kel0 = verifier().verify_kel_stream(&stream)?;
    let aid_id = kel0.state().prefix().clone().into_static();
    let did_uri = make_did_webs_uri_for_aid(&aid_id)?;
    let mut coordinator = MultisigCoordinator::new();

    let vcp_ser = RegistryInceptionBuilder::new(aid_id.clone(), salt128_nonce(b"lcm6-vcp")?)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let ixn1 = commit_all_three_multisig_ixn(
        &mut coordinator,
        &kel0,
        slots,
        Seal::Event {
            i: Identifier::SelfAddressing(vcp_ser.said().clone()),
            s: Number::new(0),
            d: vcp_ser.said().clone(),
        },
    )?;
    stream.extend_from_slice(&ixn1.0);
    let kel1 = verifier().verify_kel_stream(&stream)?;
    let vcp_tel = sign_three_member_tel_v1(&vcp_ser, slots, 1, &ixn1.1)?;

    let alias_acdc = build_designated_aliases_acdc(&aid_id, vcp_ser.said(), &did_uri)?;
    let iss_ser =
        IssueBuilder::new(alias_acdc.said().clone(), vcp_ser.said().clone(), DT_ISS).build()?;
    let ixn2 = commit_all_three_multisig_ixn(
        &mut coordinator,
        &kel1,
        slots,
        Seal::Event {
            i: Identifier::SelfAddressing(alias_acdc.said().clone()),
            s: Number::new(0),
            d: iss_ser.said().clone(),
        },
    )?;
    stream.extend_from_slice(&ixn2.0);
    let kel2 = verifier().verify_kel_stream(&stream)?;
    let iss_tel = sign_three_member_tel_v1(&iss_ser, slots, 2, &ixn2.1)?;

    let frames: [&[u8]; 6] = [
        icp_frame.as_bytes(),
        &ixn1.0,
        &ixn2.0,
        &vcp_tel,
        &iss_tel,
        alias_acdc.as_bytes(),
    ];
    let derived = derive_did_webs_artifacts(&did_uri, &kel2, &frames, &[], None)?;
    assert_conditional_proof_weights_three_two_one(&derived.did_json)
}

fn assert_conditional_proof_weights_three_two_one(did_json: &[u8]) -> TestOutcome {
    let doc: Value = serde_json::from_slice(did_json)?;
    let methods = doc["verificationMethod"]
        .as_array()
        .ok_or("missing verificationMethod array")?;
    let cond = methods
        .iter()
        .find(|entry| entry["type"].as_str() == Some("ConditionalProof2022"))
        .ok_or("missing ConditionalProof2022 entry")?;
    assert_eq!(cond["threshold"].as_u64(), Some(6));
    let weighted = cond["conditionWeightedThreshold"]
        .as_array()
        .ok_or("missing conditionWeightedThreshold array")?;
    let weights: Option<Vec<u64>> = weighted
        .iter()
        .map(|item| item["weight"].as_u64())
        .collect();
    assert_eq!(weights, Some(vec![3, 2, 1]));
    Ok(())
}

fn verify_permanent_non_rotatable_sn0_active_did_json() -> TestOutcome {
    let ephemeral = SoftwareKeyPair::from_seed(
        KeyAlgorithm::Ed25519,
        seed_from_tag(b"did-webs-perm-sn0", 0)?,
    )?;
    let basic_aid = Identifier::Basic(ephemeral.basic_prefix());
    let did_uri = make_did_webs_uri_for_aid(&basic_aid)?;

    let rip = BlindableRegistryInceptionBuilder::new(
        basic_aid.clone(),
        salt128_nonce(b"perm-sn0-rip")?,
        DT_ISS,
    )
    .build()?;
    let alias_acdc = build_designated_aliases_acdc(&basic_aid, rip.said(), &did_uri)?;
    let upd = BoundStateUpdateBuilder::new(rip.said().clone(), 1, rip.said().clone(), DT_ISS)
        .acdc(alias_acdc.said().clone())
        .state(TransactionState::new(Cow::Borrowed("issued"))?)
        .build()?;

    let bundle = frame_permanent_sn0_inception_and_tel(&ephemeral, basic_aid, &rip, &upd)?;
    let kel = verifier().verify_kel_stream(&bundle.icp)?;
    assert_eq!(kel.state().next_keys(), []);

    let frames: [&[u8]; 4] = [&bundle.icp, &bundle.rip, &bundle.upd, alias_acdc.as_bytes()];
    let derived = derive_did_webs_artifacts(&did_uri, &kel, &frames, &[], None)?;
    assert_eq!(derived.metadata.lifecycle, DidLifecycleStatus::Active);
    assert_eq!(derived.metadata.version_id, "0");
    let doc: Value = serde_json::from_slice(&derived.did_json)?;
    let methods = doc["verificationMethod"]
        .as_array()
        .ok_or("missing verificationMethod array")?;
    assert_ne!(methods.as_slice(), &[] as &[Value]);
    Ok(())
}

struct FramedPermanentSn0Bundle {
    icp: Vec<u8>,
    rip: Vec<u8>,
    upd: Vec<u8>,
}

fn frame_permanent_sn0_inception_and_tel(
    ephemeral: &SoftwareKeyPair,
    basic_aid: Identifier<'static>,
    rip: &SerializedBlindableEvent,
    upd: &SerializedBlindableEvent,
) -> Result<FramedPermanentSn0Bundle, Box<dyn Error>> {
    let icp_ser = InceptionEvent::new(InceptionFields {
        prefix: basic_aid,
        sn: Number::new(0),
        said: synthetic_said(b"perm-sn0-placeholder")?,
        keys: vec![ephemeral.verifying_key()],
        threshold: SigningThreshold::Simple(1),
        next_keys: Vec::new(),
        next_threshold: SigningThreshold::Simple(0),
        witnesses: Vec::new(),
        witness_threshold: Toad::exact(0, 0)?,
        config: Vec::new(),
        anchors: vec![
            Seal::Event {
                i: Identifier::SelfAddressing(rip.said().clone()),
                s: Number::new(0),
                d: rip.said().clone(),
            },
            Seal::Event {
                i: Identifier::SelfAddressing(rip.said().clone()),
                s: Number::new(1),
                d: upd.said().clone(),
            },
        ],
        threshold_form: ThresholdForm::HexString,
    })?
    .serialize()?;
    let icp_sig = ephemeral.sign_indexed(icp_ser.as_bytes(), 0, Some(0))?;
    let icp = icp_ser.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&icp_sig))?,
        None,
    )?;
    let src_sn0 = TelSource::new(Number::new(0), icp_ser.said().clone());
    let rip_sig = ephemeral.sign_indexed(rip.as_bytes(), 0, Some(0))?;
    let rip_sigs = ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&rip_sig))?;
    let rip_bytes = rip.frame_v2(Some(&src_sn0), Some(&rip_sigs), None, None, None)?;
    let upd_sig = ephemeral.sign_indexed(upd.as_bytes(), 0, Some(0))?;
    let upd_sigs = ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&upd_sig))?;
    let upd_bytes = upd.frame_v2(Some(&src_sn0), Some(&upd_sigs), None, None, None)?;
    Ok(FramedPermanentSn0Bundle {
        icp,
        rip: rip_bytes,
        upd: upd_bytes,
    })
}

fn verify_multi_alias_equivalent_id_filtering_and_service_rejections() -> TestOutcome {
    let mut node =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"did-webs-equiv-svc")?;
    let aid_id = node.identifier();
    let did_uri = make_did_webs_uri_for_aid(&aid_id)?;
    let peer_did_webs = format!("did:webs:peer.example:org:{}", identifier_to_qb64(&aid_id));
    let https_profile = "https://peer.example/profile";

    let vcp_ser = RegistryInceptionBuilder::new(aid_id.clone(), salt128_nonce(b"equiv-svc-vcp")?)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let vcp_tel = TelEvent::deserialize(vcp_ser.as_bytes(), json_limits())?;
    let staged_vcp = stage_v1_tel_event(&mut node.ledger, &node.custody, &node.kel, &vcp_tel)?;
    node.commit_interaction(&staged_vcp.anchored_interaction.interaction_frame)?;

    let attrs = format!(
        r#"{{"dt":"2026-04-01T09:00:00.000000+00:00","ids":["{}","{peer_did_webs}","{https_profile}"]}}"#,
        did_uri.as_str()
    );
    let alias_acdc = AcdcBuilder::with_schema_said(
        aid_id,
        parse_said_str(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(vcp_ser.said().clone())
    .untargeted_attributes(&attrs)?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let iss_ser =
        IssueBuilder::new(alias_acdc.said().clone(), vcp_ser.said().clone(), DT_ISS).build()?;
    let iss_tel = TelEvent::deserialize(iss_ser.as_bytes(), json_limits())?;
    let staged_iss = stage_v1_tel_event(&mut node.ledger, &node.custody, &node.kel, &iss_tel)?;
    node.commit_interaction(&staged_iss.anchored_interaction.interaction_frame)?;

    let frames = [
        node.event_frames[0].as_slice(),
        node.event_frames[1].as_slice(),
        node.event_frames[2].as_slice(),
        staged_vcp.tel_frame.as_bytes(),
        staged_iss.tel_frame.as_bytes(),
        alias_acdc.as_bytes(),
    ];
    let derived = derive_did_webs_artifacts(&did_uri, &node.kel, &frames, &[], None)?;
    assert_eq!(derived.metadata.equivalent_id, vec![peer_did_webs.clone()]);
    let doc: Value = serde_json::from_slice(&derived.did_json)?;
    assert_eq!(
        doc["alsoKnownAs"],
        serde_json::json!([did_uri.as_str(), peer_did_webs, https_profile])
    );

    assert_invalid_service_endpoints_rejected(&did_uri, &node.kel, &frames);
    Ok(())
}

fn assert_invalid_service_endpoints_rejected(
    did_uri: &DidWebsUri,
    kel: &VerifiedKel,
    frames: &[&[u8]],
) {
    let valid_svc = DidServiceEndpoint {
        id_fragment: String::from("svc"),
        service_type: String::from("SeloRelay"),
        service_endpoint: String::from("https://relay.selo.example/v1"),
    };
    let malformed_cases: [Vec<DidServiceEndpoint>; 6] = [
        vec![DidServiceEndpoint {
            id_fragment: String::new(),
            ..valid_svc.clone()
        }],
        vec![DidServiceEndpoint {
            id_fragment: String::from("#svc"),
            ..valid_svc.clone()
        }],
        vec![valid_svc.clone(), valid_svc.clone()],
        vec![DidServiceEndpoint {
            service_type: String::new(),
            ..valid_svc.clone()
        }],
        vec![DidServiceEndpoint {
            service_endpoint: String::from("not-a-url"),
            ..valid_svc.clone()
        }],
        vec![DidServiceEndpoint {
            service_endpoint: String::from("https://"),
            ..valid_svc
        }],
    ];
    for services in &malformed_cases {
        assert_single_service_list_rejected(did_uri, kel, frames, services);
    }
}

fn assert_single_service_list_rejected(
    did_uri: &DidWebsUri,
    kel: &VerifiedKel,
    frames: &[&[u8]],
    services: &[DidServiceEndpoint],
) {
    assert!(matches!(
        derive_did_webs_artifacts(did_uri, kel, frames, services, None),
        Err(DidWebsDeriveError::InvalidServiceEndpoint)
    ));
}

// ============================================================================
// 5. `SRK1-PRF` Hardware Passkey Recovery KDF (`PrfOutput` & `PrfRecoveryKit`)
// ============================================================================

fn simulate_webauthn_prf(passkey_secret_tag: &[u8], prf_input: &[u8; 32]) -> [u8; 32] {
    let key = *blake3::hash(passkey_secret_tag).as_bytes();
    *blake3::keyed_hash(&key, prf_input).as_bytes()
}

#[test]
fn srk1_prf_browser_recovery_route_matrix_and_prf_input_domain_separation() -> TestOutcome {
    assert_eq!(
        select_browser_recovery_route(
            PrfAvailability::Supported,
            NonPrfFallbackPreference::PhoneEnclaveDelegation
        ),
        BrowserRecoveryRoute::PasskeyPrf
    );
    assert_eq!(
        select_browser_recovery_route(
            PrfAvailability::Supported,
            NonPrfFallbackPreference::TwoSecretRecoveryKit
        ),
        BrowserRecoveryRoute::PasskeyPrf
    );
    assert_eq!(
        select_browser_recovery_route(
            PrfAvailability::Supported,
            NonPrfFallbackPreference::OfflineRecoveryCard
        ),
        BrowserRecoveryRoute::PasskeyPrf
    );
    verify_unsupported_prf_fallback_routes_and_input_hash()
}

fn verify_unsupported_prf_fallback_routes_and_input_hash() -> TestOutcome {
    assert_eq!(
        select_browser_recovery_route(
            PrfAvailability::Unsupported,
            NonPrfFallbackPreference::PhoneEnclaveDelegation
        ),
        BrowserRecoveryRoute::PhoneEnclaveDelegation
    );
    assert_eq!(
        select_browser_recovery_route(
            PrfAvailability::Unsupported,
            NonPrfFallbackPreference::TwoSecretRecoveryKit
        ),
        BrowserRecoveryRoute::TwoSecretRecoveryKit
    );
    assert_eq!(
        select_browser_recovery_route(
            PrfAvailability::Unsupported,
            NonPrfFallbackPreference::OfflineRecoveryCard
        ),
        BrowserRecoveryRoute::OfflineRecoveryCard
    );

    let aid_a = ControllerAid::new(Identifier::SelfAddressing(synthetic_said(b"prf-aid-a")?))?;
    let aid_b = ControllerAid::new(Identifier::SelfAddressing(synthetic_said(b"prf-aid-b")?))?;
    let input_a = passkey_prf_input(&aid_a);
    let input_b = passkey_prf_input(&aid_b);
    let mut expected_hasher = blake3::Hasher::new();
    expected_hasher.update(b"selo-passkey-prf-v1");
    expected_hasher.update(aid_a.to_qb64().as_bytes());
    assert_eq!(&input_a, expected_hasher.finalize().as_bytes());
    assert_ne!(input_a, input_b);
    Ok(())
}

#[test]
fn srk1_prf_output_zeroizes_caller_buffer_on_ok_and_weak_err_and_redacts_debug() -> TestOutcome {
    let mut high_entropy = *blake3::hash(b"srk1-prf-high-entropy-secret").as_bytes();
    let snapshot = high_entropy;
    let prf = PrfOutput::from_bytes(&mut high_entropy)?;
    assert_eq!(high_entropy, [0u8; 32]);

    let debug_text = format!("{prf:?}");
    let mut raw_hex = String::with_capacity(64);
    for byte in snapshot {
        write!(&mut raw_hex, "{byte:02x}")?;
    }
    let raw_slice_text = format!("{snapshot:?}");
    assert!(debug_text.contains("PrfOutput"));
    assert!(!debug_text.contains(&raw_hex));
    assert!(!debug_text.contains(&raw_slice_text));

    verify_weak_prf_buffers_zeroized_on_error();
    Ok(())
}

fn verify_weak_prf_buffers_zeroized_on_error() {
    let mut all_same = [0xA5u8; 32];
    assert!(matches!(
        PrfOutput::from_bytes(&mut all_same),
        Err(RecoveryError::WeakSecretKey)
    ));
    assert_eq!(all_same, [0u8; 32]);

    let mut ascending: [u8; 32] = core::array::from_fn(|idx| u8::try_from(idx).unwrap_or(0));
    assert!(matches!(
        PrfOutput::from_bytes(&mut ascending),
        Err(RecoveryError::WeakSecretKey)
    ));
    assert_eq!(ascending, [0u8; 32]);

    let mut descending: [u8; 32] =
        core::array::from_fn(|idx| 31u8.saturating_sub(u8::try_from(idx).unwrap_or(0)));
    assert!(matches!(
        PrfOutput::from_bytes(&mut descending),
        Err(RecoveryError::WeakSecretKey)
    ));
    assert_eq!(descending, [0u8; 32]);
}

#[test]
#[cfg_attr(miri, ignore)]
fn srk1_prf_recovery_kit_wire_round_trip_and_cold_device_aid_discovery() -> TestOutcome {
    for algorithm in [
        KeyAlgorithm::Ed25519,
        KeyAlgorithm::Secp256r1,
        KeyAlgorithm::MlDsa65,
    ] {
        verify_single_prf_kit_round_trip(algorithm)?;
    }
    Ok(())
}

fn verify_single_prf_kit_round_trip(algorithm: KeyAlgorithm) -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"srk1-prf-round-trip");
    let ctrl = IssuedControllerNode::incept_with_algorithm(algorithm, b"srk1-prf-controller")?;
    let card = RecoveryCard::generate(algorithm, &mut rng)?;

    let enroll_challenge = passkey_prf_input(&ctrl.aid);
    let mut enroll_prf_raw =
        simulate_webauthn_prf(b"hardware-fido2-cred-secret", &enroll_challenge);
    let enroll_prf = PrfOutput::from_bytes(&mut enroll_prf_raw)?;

    let kit = seal_prf_recovery_kit(ctrl.aid.clone(), &card, &enroll_prf, &mut rng)?;
    assert_eq!(kit.version(), PRF_RECOVERY_KIT_VERSION_V1);
    assert_eq!(kit.key_algorithm(), algorithm);

    let wire = kit.to_wire_bytes();
    assert!(wire.starts_with(b"SRKP"));

    // Cold-device recovery: decode `PrfRecoveryKit` first, discover `kit.aid()`, then derive PRF input!
    let parsed_kit = PrfRecoveryKit::from_wire_bytes(&wire)?;
    assert_eq!(parsed_kit, kit);
    let discovered_challenge = passkey_prf_input(parsed_kit.aid());
    let mut recovery_prf_raw =
        simulate_webauthn_prf(b"hardware-fido2-cred-secret", &discovered_challenge);
    let recovery_prf = PrfOutput::from_bytes(&mut recovery_prf_raw)?;

    let opened = open_prf_recovery_kit(&parsed_kit, &recovery_prf)?;
    verify_opened_prf_kit_matches_card(&opened, &ctrl.aid, &card)?;
    Ok(())
}

fn verify_opened_prf_kit_matches_card(
    opened: &selo_core::OpenedRecoveryKit,
    expected_aid: &ControllerAid,
    card: &RecoveryCard,
) -> TestOutcome {
    assert_eq!(opened.aid(), expected_aid);
    assert_eq!(
        opened.pre_rotation_commitment(),
        card.pre_rotation_commitment()
    );
    assert_eq!(
        opened.export_seed().expose_secret(),
        card.export_seed().expose_secret()
    );
    assert_eq!(opened.verifying_key(), card.verifying_key());
    assert_eq!(
        pq_pre_rotation_commitment(&opened.verifying_key())?,
        *card.pre_rotation_commitment()
    );
    Ok(())
}

fn locate_unique_subslice(haystack: &[u8], needle: &[u8]) -> Result<usize, Box<dyn Error>> {
    let mut matches = haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(|(idx, window)| (window == needle).then_some(idx));
    let first = matches
        .next()
        .ok_or("expected field bytes not found in PrfRecoveryKit wire")?;
    if matches.next().is_some() {
        return Err("field bytes occurred multiple times in PrfRecoveryKit wire".into());
    }
    Ok(first)
}

fn replace_subslice_in_wire(
    wire: &[u8],
    original_field: &[u8],
    replacement_field: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    assert_eq!(original_field.len(), replacement_field.len());
    let offset = locate_unique_subslice(wire, original_field)?;
    let mut mutated = wire.to_vec();
    mutated[offset..offset + replacement_field.len()].copy_from_slice(replacement_field);
    Ok(mutated)
}

fn flip_byte_in_wire_field(
    wire: &[u8],
    field_bytes: &[u8],
    relative_index: usize,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let offset = locate_unique_subslice(wire, field_bytes)?;
    let mut mutated = wire.to_vec();
    mutated[offset + relative_index] ^= 0x01;
    if mutated[offset..offset + field_bytes.len()]
        .iter()
        .all(|&b| b == 0)
    {
        mutated[offset + relative_index] ^= 0x03;
    }
    Ok(mutated)
}

#[test]
#[cfg_attr(miri, ignore)]
fn srk1_prf_recovery_kit_rejects_wrong_prf_and_every_tampered_header_or_ciphertext_field()
-> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"srk1-prf-tamper-suite");
    let ctrl = IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"tamper-aid-1")?;
    let other_ctrl =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"tamper-aid-2")?;
    let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
    let other_card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;

    let mut prf_raw = simulate_webauthn_prf(b"correct-passkey", &passkey_prf_input(&ctrl.aid));
    let prf = PrfOutput::from_bytes(&mut prf_raw)?;
    let mut wrong_prf_raw = simulate_webauthn_prf(b"wrong-passkey", &passkey_prf_input(&ctrl.aid));
    let wrong_prf = PrfOutput::from_bytes(&mut wrong_prf_raw)?;

    let kit = seal_prf_recovery_kit(ctrl.aid.clone(), &card, &prf, &mut rng)?;
    assert!(matches!(
        open_prf_recovery_kit(&kit, &wrong_prf),
        Err(RecoveryError::DecryptionFailed)
    ));

    verify_every_tampered_prf_kit_field_fails_decryption(&kit, &prf, &other_ctrl.aid, &other_card)?;
    verify_malformed_prf_kit_wire_headers_rejected(&kit.to_wire_bytes())
}

fn verify_every_tampered_prf_kit_field_fails_decryption(
    kit: &PrfRecoveryKit,
    prf: &PrfOutput,
    other_aid: &ControllerAid,
    other_card: &RecoveryCard,
) -> TestOutcome {
    let wire = kit.to_wire_bytes();
    let tampered_wires = [
        replace_subslice_in_wire(
            &wire,
            kit.aid().to_qb64().as_bytes(),
            other_aid.to_qb64().as_bytes(),
        )?,
        replace_subslice_in_wire(
            &wire,
            kit.pre_rotation_commitment().to_qb64().as_bytes(),
            other_card.pre_rotation_commitment().to_qb64().as_bytes(),
        )?,
        flip_byte_in_wire_field(&wire, kit.salt(), 7)?,
        flip_byte_in_wire_field(&wire, kit.nonce(), 3)?,
        flip_byte_in_wire_field(&wire, kit.key_commitment(), 19)?,
        flip_byte_in_wire_field(&wire, kit.ciphertext(), 5)?,
        flip_byte_in_wire_field(&wire, kit.ciphertext(), 49)?,
    ];
    for mutated_wire in &tampered_wires {
        assert_single_tampered_wire_fails_decryption(mutated_wire, prf)?;
    }
    Ok(())
}

fn assert_single_tampered_wire_fails_decryption(
    mutated_wire: &[u8],
    prf: &PrfOutput,
) -> TestOutcome {
    let parsed_tampered = PrfRecoveryKit::from_wire_bytes(mutated_wire)?;
    assert!(matches!(
        open_prf_recovery_kit(&parsed_tampered, prf),
        Err(RecoveryError::DecryptionFailed)
    ));
    Ok(())
}

fn verify_malformed_prf_kit_wire_headers_rejected(valid_wire: &[u8]) -> TestOutcome {
    assert!(matches!(
        PrfRecoveryKit::from_wire_bytes(&[]),
        Err(RecoveryError::KitWireBound)
    ));
    assert!(matches!(
        PrfRecoveryKit::from_wire_bytes(&[0u8; MAX_RECOVERY_KIT_WIRE_BYTES]),
        Err(RecoveryError::MalformedKitWire)
    ));
    assert!(matches!(
        PrfRecoveryKit::from_wire_bytes(&[0u8; MAX_RECOVERY_KIT_WIRE_BYTES + 1]),
        Err(RecoveryError::KitWireBound)
    ));

    let mut wrong_magic = valid_wire.to_vec();
    wrong_magic[..4].copy_from_slice(b"SRK1");
    assert!(matches!(
        PrfRecoveryKit::from_wire_bytes(&wrong_magic),
        Err(RecoveryError::MalformedKitWire)
    ));

    let mut trailing = valid_wire.to_vec();
    trailing.push(0x00);
    assert!(matches!(
        PrfRecoveryKit::from_wire_bytes(&trailing),
        Err(RecoveryError::MalformedKitWire)
    ));

    verify_nontransferable_aid_in_prf_wire_rejected(valid_wire)
}

fn verify_nontransferable_aid_in_prf_wire_rejected(valid_wire: &[u8]) -> TestOutcome {
    let parsed = PrfRecoveryKit::from_wire_bytes(valid_wire)?;
    let non_trans_kp = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed_from_tag(b"prf-nontrans", 0)?,
    )?;
    let non_trans_qb64 = non_trans_kp.basic_prefix().to_qb64();
    let mutated = replace_subslice_in_wire(
        valid_wire,
        parsed.aid().to_qb64().as_bytes(),
        non_trans_qb64.as_bytes(),
    )?;
    assert!(matches!(
        PrfRecoveryKit::from_wire_bytes(&mutated),
        Err(RecoveryError::NonTransferableAid | RecoveryError::MalformedKitWire)
    ));
    Ok(())
}

// ============================================================================
// 6. `cargo-mutants` Boundary & Branch-Independence Killers
// ============================================================================

#[test]
#[cfg_attr(miri, ignore)]
fn did_webs_rejects_malformed_uri_entries_in_designated_aliases_ids() -> TestOutcome {
    let valid_custom_uri = "custom+v1.0-alpha://peer.example/org%20name";
    let positive_bundle = mint_secondary_alias_bundle(b"uri-pos-custom", valid_custom_uri)?;
    let positive = derive_secondary_alias_bundle(&positive_bundle)?;
    assert_eq!(positive.metadata.lifecycle, DidLifecycleStatus::Active);

    let malformed_aliases = [
        "",
        "not-a-uri-no-colon",
        ":rest",
        "1bad:rest",
        "bad_scheme:rest",
        "bad+scheme!:rest",
        "https:",
        "https://example.com/%ZZ",
        "https://example.com/%2",
        "https://example.com/bad space",
        "https://example.com/%20bad space",
    ];
    for (idx, bad_alias) in malformed_aliases.iter().enumerate() {
        let tag_byte = u8::try_from(idx)?;
        assert_bad_alias_rejected_as_malformed_did_json(&[b'u', b'r', b'i', tag_byte], bad_alias)?;
    }
    Ok(())
}

fn assert_bad_alias_rejected_as_malformed_did_json(tag: &[u8], bad_alias: &str) -> TestOutcome {
    let bundle = mint_secondary_alias_bundle(tag, bad_alias)?;
    let outcome = derive_secondary_alias_bundle(&bundle);
    assert!(
        matches!(
            outcome,
            Err(DidWebsDeriveError::Verify(
                DidWebsVerifyError::MalformedDidJson
            ))
        ),
        "expected MalformedDidJson for alias {bad_alias:?}, got {outcome:?}"
    );
    Ok(())
}

struct SecondaryAliasBundle {
    did_uri: DidWebsUri,
    node: IssuedControllerNode,
    vcp_frame: CesrFrame,
    iss_frame: CesrFrame,
    alias_acdc: SerializedAcdc,
}

fn derive_secondary_alias_bundle(
    bundle: &SecondaryAliasBundle,
) -> Result<DerivedDidWebsArtifacts, DidWebsDeriveError> {
    let frames = [
        bundle.node.event_frames[0].as_slice(),
        bundle.node.event_frames[1].as_slice(),
        bundle.node.event_frames[2].as_slice(),
        bundle.vcp_frame.as_bytes(),
        bundle.iss_frame.as_bytes(),
        bundle.alias_acdc.as_bytes(),
    ];
    derive_did_webs_artifacts(&bundle.did_uri, &bundle.node.kel, &frames, &[], None)
}

fn mint_secondary_alias_bundle(
    tag: &[u8],
    secondary_alias: &str,
) -> Result<SecondaryAliasBundle, Box<dyn Error>> {
    let mut node = IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, tag)?;
    let aid_id = node.identifier();
    let did_uri = make_did_webs_uri_for_aid(&aid_id)?;

    let vcp_ser = RegistryInceptionBuilder::new(aid_id.clone(), salt128_nonce(tag)?)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let vcp_tel = TelEvent::deserialize(vcp_ser.as_bytes(), json_limits())?;
    let staged_vcp = stage_v1_tel_event(&mut node.ledger, &node.custody, &node.kel, &vcp_tel)?;
    node.commit_interaction(&staged_vcp.anchored_interaction.interaction_frame)?;

    let attrs = serde_json::json!({
        "dt": "2026-04-01T09:00:00.000000+00:00",
        "ids": [did_uri.as_str(), secondary_alias],
    })
    .to_string();
    let alias_acdc = AcdcBuilder::with_schema_said(
        aid_id,
        parse_said_str(DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID)?,
    )
    .registry(vcp_ser.said().clone())
    .untargeted_attributes(&attrs)?
    .rules_json(DESIGNATED_ALIASES_PUBLIC_RULES_JSON)?
    .build()?;
    let iss_ser =
        IssueBuilder::new(alias_acdc.said().clone(), vcp_ser.said().clone(), DT_ISS).build()?;
    let iss_tel = TelEvent::deserialize(iss_ser.as_bytes(), json_limits())?;
    let staged_iss = stage_v1_tel_event(&mut node.ledger, &node.custody, &node.kel, &iss_tel)?;
    node.commit_interaction(&staged_iss.anchored_interaction.interaction_frame)?;
    Ok(SecondaryAliasBundle {
        did_uri,
        node,
        vcp_frame: staged_vcp.tel_frame,
        iss_frame: staged_iss.tel_frame,
        alias_acdc,
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn ipex_rehydrate_length_mismatches_wrong_turn_and_wrong_recipient_guards() -> TestOutcome {
    let applicant =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"ipex-mut-applicant")?;
    let mut issuer =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"ipex-mut-issuer")?;
    let bystander =
        IssuedControllerNode::incept_with_algorithm(KeyAlgorithm::Ed25519, b"ipex-mut-bystander")?;
    let applicant_id = applicant.identifier();
    let cred = mint_v1_graduated_org_credential(
        &mut issuer,
        &applicant_id,
        ORG_ATTRIBUTES_JSON,
        b"ipex-mut-cred",
    )?;

    verify_ipex_rehydrate_independent_length_mismatches(&applicant, &issuer, &cred)?;
    verify_ipex_wrong_turn_and_wrong_recipient_guards(&applicant, &issuer, &bystander, &cred)
}

fn verify_ipex_rehydrate_independent_length_mismatches(
    applicant: &IssuedControllerNode,
    issuer: &IssuedControllerNode,
    cred: &V1CredentialFixture,
) -> TestOutcome {
    let applicant_id = applicant.identifier();
    let issuer_id = issuer.identifier();
    let applicant_state = applicant.kel.state();
    let profile = CredentialProfile::standard();
    let StartedIpexExchange { frame, .. } = IpexExchangeMachine::start_apply(
        &OutboundApplyDraft {
            sender: &applicant_id,
            recipient: &issuer_id,
            schema_said: &cred.schema_said,
            attributes_json: "{}",
            message: "rehydrate length mismatch probe",
            datetime: DT_APPLY,
        },
        &applicant.custody,
        &applicant_state,
        &profile,
        json_limits(),
    )?;
    let frames = [frame];

    // Empty frames slice.
    assert!(matches!(
        IpexExchangeMachine::rehydrate_from_frames(&[], None, &[], &[], &profile, ipex_limits()),
        Err(IpexMachineError::Decision(
            IpexDecisionError::MissingConversation
        ))
    ));
    // (a) `step_evidences` wrong length (0 and 2) while `step_blindables` matches (1).
    assert!(matches!(
        IpexExchangeMachine::rehydrate_from_frames(
            &frames,
            None,
            &[],
            &[None],
            &profile,
            ipex_limits()
        ),
        Err(IpexMachineError::Decision(
            IpexDecisionError::MissingConversation
        ))
    ));
    assert!(matches!(
        IpexExchangeMachine::rehydrate_from_frames(
            &frames,
            None,
            &[
                IpexEvidence::sender(&applicant_state),
                IpexEvidence::sender(&applicant_state),
            ],
            &[None],
            &profile,
            ipex_limits(),
        ),
        Err(IpexMachineError::Decision(
            IpexDecisionError::MissingConversation
        ))
    ));
    // (b) `step_evidences` matches (1) while `step_blindables` has wrong length (0 and 2).
    verify_rehydrate_blindables_length_mismatch(&frames, &applicant_state, &profile);
    Ok(())
}

fn verify_rehydrate_blindables_length_mismatch(
    frames: &[CesrFrame],
    applicant_state: &keri::KeyState<'_>,
    profile: &CredentialProfile<'_>,
) {
    assert!(matches!(
        IpexExchangeMachine::rehydrate_from_frames(
            frames,
            None,
            &[IpexEvidence::sender(applicant_state)],
            &[],
            profile,
            ipex_limits(),
        ),
        Err(IpexMachineError::Decision(
            IpexDecisionError::MissingConversation
        ))
    ));
    assert!(matches!(
        IpexExchangeMachine::rehydrate_from_frames(
            frames,
            None,
            &[IpexEvidence::sender(applicant_state)],
            &[None, None],
            profile,
            ipex_limits(),
        ),
        Err(IpexMachineError::Decision(
            IpexDecisionError::MissingConversation
        ))
    ));
}

fn verify_ipex_wrong_turn_and_wrong_recipient_guards(
    applicant: &IssuedControllerNode,
    issuer: &IssuedControllerNode,
    bystander: &IssuedControllerNode,
    cred: &V1CredentialFixture,
) -> TestOutcome {
    let applicant_id = applicant.identifier();
    let issuer_id = issuer.identifier();
    let bystander_id = bystander.identifier();
    let applicant_state = applicant.kel.state();
    let issuer_state = issuer.kel.state();
    let profile = CredentialProfile::standard();

    let StartedIpexExchange {
        machine: mut applicant_machine,
        frame: apply_frame,
    } = IpexExchangeMachine::start_apply(
        &OutboundApplyDraft {
            sender: &applicant_id,
            recipient: &issuer_id,
            schema_said: &cred.schema_said,
            attributes_json: "{}",
            message: "turn and holder guard apply",
            datetime: DT_APPLY,
        },
        &applicant.custody,
        &applicant_state,
        &profile,
        json_limits(),
    )?;
    let mut issuer_machine =
        IpexExchangeMachine::accept_apply(&apply_frame, &applicant_state, &profile, json_limits())?;

    // WrongTurnParticipant when `last_sender == applicant` (applicant tries `send_spurn` right after `Apply`).
    assert!(matches!(
        applicant_machine.send_spurn(
            &applicant_id,
            "self-spurn out of turn",
            DT_SPURN,
            &applicant.custody,
            &applicant_state,
            ipex_limits(),
        ),
        Err(IpexMachineError::WrongTurnParticipant)
    ));

    let offer_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_state),
        anchor_state: None,
        chain: &[],
    };
    let compact_json = core::str::from_utf8(cred.compact_acdc.as_bytes())?;

    // WrongTurnParticipant when applicant tries to `send_offer` right after `Apply`.
    assert!(matches!(
        applicant_machine.send_offer(
            &OutboundOfferDraft {
                issuer: &applicant_id,
                intended_holder: &applicant_id,
                acdc_json: compact_json,
                message: "applicant self-offer out of turn",
                datetime: DT_OFFER,
            },
            &applicant.custody,
            &offer_ev,
            ipex_limits(),
        ),
        Err(IpexMachineError::WrongTurnParticipant)
    ));

    // WrongRecipient when `send_offer` names `intended_holder != machine.applicant()`.
    assert!(matches!(
        issuer_machine.send_offer(
            &OutboundOfferDraft {
                issuer: &issuer_id,
                intended_holder: &bystander_id,
                acdc_json: compact_json,
                message: "offer to wrong holder",
                datetime: DT_OFFER,
            },
            &issuer.custody,
            &offer_ev,
            ipex_limits(),
        ),
        Err(IpexMachineError::Decision(
            IpexDecisionError::WrongRecipient
        ))
    ));

    verify_post_offer_turn_and_grant_recipient_guards(
        applicant,
        issuer,
        &bystander_id,
        cred,
        &mut applicant_machine,
        &mut issuer_machine,
    )
}

fn verify_post_offer_turn_and_grant_recipient_guards(
    applicant: &IssuedControllerNode,
    issuer: &IssuedControllerNode,
    bystander_id: &Identifier<'static>,
    cred: &V1CredentialFixture,
    applicant_machine: &mut IpexExchangeMachine,
    issuer_machine: &mut IpexExchangeMachine,
) -> TestOutcome {
    let applicant_id = applicant.identifier();
    let issuer_id = issuer.identifier();
    let applicant_state = applicant.kel.state();
    let issuer_state = issuer.kel.state();
    let offer_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_state),
        anchor_state: None,
        chain: &[],
    };
    let offer_frame = issuer_machine.send_offer(
        &OutboundOfferDraft {
            issuer: &issuer_id,
            intended_holder: &applicant_id,
            acdc_json: core::str::from_utf8(cred.compact_acdc.as_bytes())?,
            message: "valid compact offer",
            datetime: DT_OFFER,
        },
        &issuer.custody,
        &offer_ev,
        ipex_limits(),
    )?;
    applicant_machine.ingest_inbound(&offer_frame, &offer_ev, None, ipex_limits())?;

    // WrongTurnParticipant when `last_sender == issuer` (issuer tries `send_agree` after `Offer`).
    assert!(matches!(
        issuer_machine.send_agree(
            &issuer_id,
            "issuer self-agree out of turn",
            DT_AGREE,
            &issuer.custody,
            &issuer_state,
            ipex_limits(),
        ),
        Err(IpexMachineError::WrongTurnParticipant)
    ));

    let agree_frame = applicant_machine.send_agree(
        &applicant_id,
        "valid agree",
        DT_AGREE,
        &applicant.custody,
        &applicant_state,
        ipex_limits(),
    )?;
    issuer_machine.ingest_inbound(
        &agree_frame,
        &IpexEvidence::sender(&applicant_state),
        None,
        ipex_limits(),
    )?;

    let grant_ev = IpexEvidence {
        sender_state: Some(&issuer_state),
        schema: Some(&cred.pinned_schema),
        registry: Some(&cred.registry_state),
        credential_state: Some(&cred.credential_state),
        issuer_state: Some(&issuer_state),
        anchor_state: Some(&issuer_state),
        chain: &[],
    };
    // WrongRecipient when `send_grant` names `recipient != machine.applicant()`.
    assert!(matches!(
        issuer_machine.send_grant(
            &OutboundGrantDraft {
                issuer: &issuer_id,
                recipient: bystander_id,
                acdc_json: core::str::from_utf8(cred.full_acdc.as_bytes())?,
                v1_iss_json: Some(&cred.iss_body_json),
                blindable_iss_json: None,
                anchor_kel_event_json: Some(&cred.anchor_ixn_json),
                message: "grant to wrong recipient",
                datetime: DT_GRANT,
            },
            &issuer.custody,
            &grant_ev,
            None,
            ipex_limits(),
        ),
        Err(IpexMachineError::Decision(
            IpexDecisionError::WrongRecipient
        ))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn multisig_mutant_guards_withdraw_mismatch_invalid_kel_states_and_sig_order() -> TestOutcome {
    verify_withdraw_mismatched_said_at_same_sn_preserves_active_ceremony()?;
    verify_propose_interaction_rejects_nontransferable_deactivated_and_eo()?;
    verify_propose_rotation_rejects_empty_next_keys_and_unreachable_nt()?;
    verify_assembled_signatures_strictly_ascending_from_out_of_order_shares()
}

fn verify_withdraw_mismatched_said_at_same_sn_preserves_active_ceremony() -> TestOutcome {
    let slots = sorted_three_member_slots(b"msig-withdraw-guard")?;
    let (_, kel0) = incept_two_of_n_multisig_kel(
        &[&slots[0], &slots[1], &slots[2]],
        &SigningThreshold::Simple(2),
    )?;

    let mut coord = MultisigCoordinator::new();
    let ixn_a = coord.propose_interaction(
        &kel0,
        vec![Seal::Digest {
            d: synthetic_said(b"withdraw-guard-ixn-a")?,
        }],
    )?;
    let mut scratch_coord = MultisigCoordinator::new();
    let ixn_b = scratch_coord.propose_interaction(
        &kel0,
        vec![Seal::Digest {
            d: synthetic_said(b"withdraw-guard-ixn-b")?,
        }],
    )?;
    assert_eq!(ixn_a.coordinate.sn(), ixn_b.coordinate.sn());
    assert_ne!(ixn_a.coordinate.said(), ixn_b.coordinate.said());

    let s0 = slots[0]
        .active_pair
        .sign_indexed(&ixn_a.canonical_event_bytes, 0, Some(0))?;
    assert_eq!(
        coord.ingest_share(&ixn_a.coordinate, s0)?,
        MultisigProgress::AwaitingQuorum { accepted_count: 1 }
    );
    assert_active_coordinator_debug_includes_proposed_event(&coord, &ixn_a);

    // Same `(aid, sn=1)`, different SAID -> refused without evicting `ixn_a`!
    assert!(matches!(
        coord.withdraw(&ixn_b.coordinate),
        Err(MultisigError::UnknownOrDuplicateCeremony)
    ));
    let s1 = slots[1]
        .active_pair
        .sign_indexed(&ixn_a.canonical_event_bytes, 1, Some(1))?;
    assert!(matches!(
        coord.ingest_share(&ixn_a.coordinate, s1)?,
        MultisigProgress::QuorumMet { .. }
    ));
    Ok(())
}

fn assert_active_coordinator_debug_includes_proposed_event(
    coord: &MultisigCoordinator,
    notice: &MultisigCoSignNotice,
) {
    let debug_out = format!("{coord:?}");
    let expected_proposed = format!("ProposedEvent {{ said: {:?}", notice.coordinate.said());
    assert!(debug_out.contains("ProposedEvent"));
    assert!(debug_out.contains(&expected_proposed));
}

fn build_nontransferable_single_key_kel(tag: &[u8]) -> Result<VerifiedKel, Box<dyn Error>> {
    let non_trans = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed_from_tag(tag, 0)?,
    )?;
    let icp_ser = InceptionEvent::new(InceptionFields {
        prefix: Identifier::Basic(non_trans.basic_prefix()),
        sn: Number::new(0),
        said: synthetic_said(b"nontrans-icp-placeholder")?,
        keys: vec![non_trans.verifying_key()],
        threshold: SigningThreshold::Simple(1),
        next_keys: Vec::new(),
        next_threshold: SigningThreshold::Simple(0),
        witnesses: Vec::new(),
        witness_threshold: Toad::exact(0, 0)?,
        config: Vec::new(),
        anchors: Vec::new(),
        threshold_form: ThresholdForm::HexString,
    })?
    .serialize()?;
    let sig = non_trans.sign_indexed(icp_ser.as_bytes(), 0, Some(0))?;
    let icp_bytes = icp_ser.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&sig))?,
        None,
    )?;
    Ok(verifier().verify_kel_stream(&icp_bytes)?)
}

fn build_establishment_only_kel(tag: &[u8]) -> Result<VerifiedKel, Box<dyn Error>> {
    let active = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_tag(tag, 0)?)?;
    let next = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_tag(tag, 1)?)?;
    let custody = SoftwareCustody::with_initial_keys(active, next, seed_from_tag(tag, 2)?)?;
    let config =
        InceptionConfig::from_custody(&custody)?.with_config_traits(vec![ConfigTrait::EstOnly]);
    let incepted = incept(&custody, &config)?;
    Ok(verifier().verify_kel_stream(incepted.inception_frame.as_bytes())?)
}

fn verify_propose_interaction_rejects_nontransferable_deactivated_and_eo() -> TestOutcome {
    let seal = Seal::Digest {
        d: synthetic_said(b"propose-ixn-invalid-state")?,
    };
    let mut coord = MultisigCoordinator::new();

    // (a) Non-transferable single-key KEL (`!is_transferable()`).
    let nontrans_kel = build_nontransferable_single_key_kel(b"msig-nontrans-kel")?;
    assert!(!nontrans_kel.state().is_transferable());
    assert!(matches!(
        coord.propose_interaction(&nontrans_kel, vec![seal.clone()]),
        Err(MultisigError::InvalidParticipants)
    ));

    // (b) Rotated-to-empty deactivated KEL (`next_keys().is_empty()` at `sn > 0`).
    let deactivated_fixture =
        build_single_sig_did_webs_fixture(KeyAlgorithm::Ed25519, b"msig-deact-ixn-kel")?;
    assert_eq!(deactivated_fixture.deactivated_kel.state().next_keys(), []);
    assert!(matches!(
        coord.propose_interaction(&deactivated_fixture.deactivated_kel, vec![seal.clone()]),
        Err(MultisigError::InvalidParticipants)
    ));

    // (c) Transferable KEL with `ConfigTrait::EstablishmentOnly` (`c: ["EO"]` + non-empty `next_keys`).
    let eo_kel = build_establishment_only_kel(b"msig-eo-ixn-kel")?;
    assert!(eo_kel.state().is_transferable());
    assert_ne!(eo_kel.state().next_keys(), []);
    assert!(eo_kel.state().is_establishment_only());
    assert!(matches!(
        coord.propose_interaction(&eo_kel, vec![seal]),
        Err(MultisigError::InvalidParticipants)
    ));
    Ok(())
}

fn verify_propose_rotation_rejects_empty_next_keys_and_unreachable_nt() -> TestOutcome {
    let slots = sorted_three_member_slots(b"msig-prior-opening-guard")?;
    let outsider_a = MultisigMemberSlot::from_tag(b"msig-prior-outsider-a", 0)?;
    let outsider_b = MultisigMemberSlot::from_tag(b"msig-prior-outsider-b", 0)?;
    let mut coord = MultisigCoordinator::new();

    // (a) Transferable KEL with `next_keys = []` (both at `sn == 0` and rotated at `sn > 0`) cannot rotate.
    let ephemeral_signer = SoftwareKeyPair::from_seed(
        KeyAlgorithm::Ed25519,
        seed_from_tag(b"msig-perm-sn0-rot", 0)?,
    )?;
    let perm_sn0_icp = InceptionEvent::new(InceptionFields {
        prefix: Identifier::Basic(ephemeral_signer.basic_prefix()),
        sn: Number::new(0),
        said: synthetic_said(b"msig-perm-sn0-placeholder")?,
        keys: vec![ephemeral_signer.verifying_key()],
        threshold: SigningThreshold::Simple(1),
        next_keys: Vec::new(),
        next_threshold: SigningThreshold::Simple(0),
        witnesses: Vec::new(),
        witness_threshold: Toad::exact(0, 0)?,
        config: Vec::new(),
        anchors: Vec::new(),
        threshold_form: ThresholdForm::HexString,
    })?
    .serialize()?;
    let perm_sn0_sig = ephemeral_signer.sign_indexed(perm_sn0_icp.as_bytes(), 0, Some(0))?;
    let perm_sn0_bytes = perm_sn0_icp.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&perm_sn0_sig))?,
        None,
    )?;
    let perm_sn0_kel = verifier().verify_kel_stream(&perm_sn0_bytes)?;
    assert!(matches!(
        coord.propose_rotation(MultisigRotationSpec {
            prior_kel: &perm_sn0_kel,
            new_participants: vec![
                slots[0].rotated_participant()?,
                slots[1].rotated_participant()?,
            ],
            new_signing_threshold: SigningThreshold::Simple(2),
            new_next_threshold: SigningThreshold::Simple(2),
        }),
        Err(MultisigError::InvalidParticipants)
    ));

    let deactivated_fixture =
        build_single_sig_did_webs_fixture(KeyAlgorithm::Ed25519, b"msig-deact-rot-kel")?;
    assert!(matches!(
        coord.propose_rotation(MultisigRotationSpec {
            prior_kel: &deactivated_fixture.deactivated_kel,
            new_participants: vec![
                slots[0].rotated_participant()?,
                slots[1].rotated_participant()?,
            ],
            new_signing_threshold: SigningThreshold::Simple(2),
            new_next_threshold: SigningThreshold::Simple(2),
        }),
        Err(MultisigError::InvalidParticipants)
    ));

    // (b) Active transferable 2-of-3 KEL (`nt = Simple(2)`) where `new_participants` only open 1 commitment (`!reachable`).
    let (_, kel0) = incept_two_of_n_multisig_kel(
        &[&slots[0], &slots[1], &slots[2]],
        &SigningThreshold::Simple(2),
    )?;
    assert!(matches!(
        coord.propose_rotation(MultisigRotationSpec {
            prior_kel: &kel0,
            new_participants: vec![
                slots[0].rotated_participant()?,
                outsider_a.participant,
                outsider_b.participant,
            ],
            new_signing_threshold: SigningThreshold::Simple(2),
            new_next_threshold: SigningThreshold::Simple(2),
        }),
        Err(MultisigError::InvalidParticipants)
    ));
    Ok(())
}

fn verify_assembled_signatures_strictly_ascending_from_out_of_order_shares() -> TestOutcome {
    let slots = sorted_three_member_slots(b"msig-sig-sort-order")?;

    // 2-of-3 ceremony: ingest `index = 2` first, then `index = 0` -> `[0, 2]`.
    let mut two_of_three = MultisigCoordinator::new();
    let notice_2of3 = two_of_three.propose_inception(MultisigInceptionSpec {
        participants: vec![
            slots[0].participant.clone(),
            slots[1].participant.clone(),
            slots[2].participant.clone(),
        ],
        signing_threshold: SigningThreshold::Simple(2),
        next_threshold: SigningThreshold::Simple(2),
        witnesses: Vec::new(),
        witness_threshold: 0,
        delegator: None,
    })?;
    let share2 =
        slots[2]
            .active_pair
            .sign_indexed(&notice_2of3.canonical_event_bytes, 2, Some(2))?;
    let share0 =
        slots[0]
            .active_pair
            .sign_indexed(&notice_2of3.canonical_event_bytes, 0, Some(0))?;
    let _ = two_of_three.ingest_share(&notice_2of3.coordinate, share2)?;
    let MultisigProgress::QuorumMet {
        assembled_frame: frame_2of3,
    } = two_of_three.ingest_share(&notice_2of3.coordinate, share0)?
    else {
        return Err("expected QuorumMet on reverse-order 2-of-3 shares".into());
    };
    assert_eq!(parsed_signer_indices(&frame_2of3)?, vec![0, 2]);

    // 3-of-3 ceremony: ingest `index = 2`, then `index = 0`, then middle `index = 1` -> `[0, 1, 2]`.
    verify_three_of_three_middle_insertion_order(&slots)
}

fn verify_three_of_three_middle_insertion_order(slots: &[MultisigMemberSlot; 3]) -> TestOutcome {
    let mut three_of_three = MultisigCoordinator::new();
    let notice_3of3 = three_of_three.propose_inception(MultisigInceptionSpec {
        participants: vec![
            slots[0].participant.clone(),
            slots[1].participant.clone(),
            slots[2].participant.clone(),
        ],
        signing_threshold: SigningThreshold::Simple(3),
        next_threshold: SigningThreshold::Simple(3),
        witnesses: Vec::new(),
        witness_threshold: 0,
        delegator: None,
    })?;
    let s2 = slots[2]
        .active_pair
        .sign_indexed(&notice_3of3.canonical_event_bytes, 2, Some(2))?;
    let s0 = slots[0]
        .active_pair
        .sign_indexed(&notice_3of3.canonical_event_bytes, 0, Some(0))?;
    let s1 = slots[1]
        .active_pair
        .sign_indexed(&notice_3of3.canonical_event_bytes, 1, Some(1))?;
    let _ = three_of_three.ingest_share(&notice_3of3.coordinate, s2)?;
    let _ = three_of_three.ingest_share(&notice_3of3.coordinate, s0)?;
    let MultisigProgress::QuorumMet {
        assembled_frame: frame_3of3,
    } = three_of_three.ingest_share(&notice_3of3.coordinate, s1)?
    else {
        return Err("expected QuorumMet on [2, 0, 1] 3-of-3 shares".into());
    };
    assert_eq!(parsed_signer_indices(&frame_3of3)?, vec![0, 1, 2]);
    Ok(())
}

fn parsed_signer_indices(frame: &CesrFrame) -> Result<Vec<u32>, Box<dyn Error>> {
    let (msg, rest) = EventMessage::parse_with_genus(
        frame.as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        CesrVersion::V1,
    )?;
    assert_eq!(rest, b"");
    Ok(msg.sigs().iter().map(Siger::index).collect())
}
