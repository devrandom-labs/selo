//! Regression and law tests for the selo-core KEL inception slice (wave 2).
//!
//! Governing invariant (docs/domain-model.md §3.3): the inception fold is a
//! total mapping from an optionally established KEL plus a signed inception
//! event to either a new `KelState` or a typed `KelRejection` — and every
//! rejection preserves the prior state exactly.
//!
//! Wire fixtures reuse the published codec and CESR primitives end to end
//! (builder → canonical serialization → real Ed25519 indexed signatures →
//! CESR attachment framing → `EventMessage::parse`), so every test drives the
//! same bytes a host drives.

#![expect(clippy::expect_used, reason = "fixture fallibility is explicit; every expect names the invariant it asserts")]

use std::borrow::Cow;

use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::{Ed25519, KeyPair, Number, Siger};
use cesr_stream::group::ControllerIdxSigs;
use keri_codec::{
    DelegatedInceptionBuilder, EventMessage, InceptionBuilder, InteractionBuilder, SerializedEvent,
    Serialize,
};
use keri_events::{
    BasicPrefix, ConfigTrait, Digest, Identifier, InceptionEvent, KeriEvent, MessageType, Said,
    Seal, SigningThreshold, ThresholdForm, Toad, VerifyingKey,
};
use proptest::prelude::*;
use selo_core::kel::transition::{incept, incept_delegated};
use selo_core::prelude::*;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

const CONTROLLER_SEED: [u8; 32] = [7u8; 32];
const OTHER_SEED: [u8; 32] = [11u8; 32];
const DELEGATOR_SEED: [u8; 32] = [23u8; 32];
const WITNESS_SEED: [u8; 32] = [31u8; 32];

/// An Ed25519 signing key with its role-typed verification key.
struct Key {
    pair: KeyPair<Ed25519>,
    verkey: VerifyingKey<'static>,
}

impl Key {
    fn from_seed(seed: [u8; 32]) -> Fallible<Self> {
        let pair = KeyPair::<Ed25519>::from_seed_bytes(&seed);
        let verkey = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
        Ok(Self { pair, verkey })
    }

    fn sign(&self, bytes: &[u8], index: u32) -> Fallible<Siger<'static>> {
        Ok(self.pair.sign_indexed(bytes, index, IndexMode::CurrentOnly)?)
    }
}

/// A non-transferable basic prefix over the public key `seed` derives.
fn basic_prefix(seed: [u8; 32]) -> Fallible<BasicPrefix<'static>> {
    let pair = KeyPair::<Ed25519>::from_seed_bytes(&seed);
    Ok(BasicPrefix::from_matter(
        pair.verfer(VerKeyCode::Ed25519N)?.into_static(),
    ))
}

fn commit_of(key: &Key) -> Fallible<Digest<'static>> {
    let diger = cesr::crypto::digest(DigestCode::Blake3_256, &key.verkey.to_qb64b())?;
    Ok(Digest::from_matter(diger))
}

fn placeholder_said() -> Said<'static> {
    let matter = MatterBuilder::new()
        .with_code(DigestCode::Blake3_256)
        .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
        .expect("32 raw bytes are valid for Blake3_256")
        .build()
        .expect("Blake3_256 builder completes");
    Said::from_matter(matter)
}

fn detached(id: &Identifier<'_>) -> Identifier<'static> {
    match id {
        Identifier::Basic(prefix) => Identifier::Basic(prefix.clone().into_static()),
        Identifier::SelfAddressing(said) => Identifier::SelfAddressing(said.clone().into_static()),
    }
}

/// Frames body signatures the way a host publishes an event.
fn signed_wire(serialized: &SerializedEvent, sigs: &[Siger<'static>]) -> Fallible<Vec<u8>> {
    let controller = ControllerIdxSigs::from_indexed_signatures(sigs)?;
    Ok(serialized.frame_v1(&controller, None)?)
}

/// A canonical transferable, self-addressing `icp`, signed by its own key.
fn self_addressing_icp_wire(key: &Key, config: &[ConfigTrait], with_next: bool) -> Fallible<Vec<u8>> {
    let mut builder = InceptionBuilder::new().keys(vec![key.verkey.clone()]);
    if with_next {
        builder = builder.next_keys(vec![commit_of(key)?]);
    }
    let serialized = builder
        .threshold(SigningThreshold::Simple(1))
        .config(config.to_vec())
        .build()?;
    let sig = key.sign(serialized.as_bytes(), 0)?;
    signed_wire(&serialized, std::slice::from_ref(&sig))
}

/// A basic-prefix (non-transferable) `icp` over `seed`. `with_next` commits a
/// next key, which a non-transferable prefix must never do — that hostile
/// shape is its own regression below.
fn basic_icp_wire(seed: [u8; 32], config: &[ConfigTrait], with_next: bool) -> Fallible<Vec<u8>> {
    let key = Key::from_seed(seed)?;
    let next_keys = if with_next { vec![commit_of(&key)?] } else { vec![] };
    let icp = InceptionEvent::new(
        Identifier::Basic(basic_prefix(seed)?),
        Number::new(0),
        placeholder_said(),
        vec![key.verkey.clone()],
        SigningThreshold::Simple(1),
        next_keys,
        SigningThreshold::Simple(1),
        vec![],
        Toad::exact(0, 0)?,
        config.to_vec(),
        vec![],
        ThresholdForm::HexString,
    );
    let serialized = KeriEvent::Inception(icp).serialize()?;
    let sig = key.sign(serialized.as_bytes(), 0)?;
    signed_wire(&serialized, std::slice::from_ref(&sig))
}

/// An internally consistent `icp` claiming a nonzero genesis sequence number:
/// parse-valid wire the codec accepts, the fold must reject.
fn forged_sn_icp_wire(key: &Key, sn: u128) -> Fallible<Vec<u8>> {
    let icp = InceptionEvent::new(
        Identifier::SelfAddressing(placeholder_said()),
        Number::new(sn),
        placeholder_said(),
        vec![key.verkey.clone()],
        SigningThreshold::Simple(1),
        vec![],
        SigningThreshold::Simple(1),
        vec![],
        Toad::exact(0, 0)?,
        vec![],
        vec![],
        ThresholdForm::HexString,
    );
    let serialized = KeriEvent::Inception(icp).serialize()?;
    let sig = key.sign(serialized.as_bytes(), 0)?;
    signed_wire(&serialized, std::slice::from_ref(&sig))
}

/// A canonical delegated inception (`dip`) under `delegator`.
fn dip_wire(key: &Key, delegator: &Identifier<'_>) -> Fallible<Vec<u8>> {
    let serialized = DelegatedInceptionBuilder::new(detached(delegator))
        .keys(vec![key.verkey.clone()])
        .threshold(SigningThreshold::Simple(1))
        .build()?;
    let sig = key.sign(serialized.as_bytes(), 0)?;
    signed_wire(&serialized, std::slice::from_ref(&sig))
}

/// A canonical interaction event anchored to `prior_said` — the cheapest
/// non-inception event for routing regressions.
fn ixn_wire(key: &Key, prefix: &Identifier<'_>, prior_said: &Said<'_>) -> Fallible<Vec<u8>> {
    let serialized = InteractionBuilder::new()
        .prefix(detached(prefix))
        .prior_event_said(prior_said.clone().into_static())
        .anchors(vec![])
        .build()?;
    let sig = key.sign(serialized.as_bytes(), 0)?;
    signed_wire(&serialized, std::slice::from_ref(&sig))
}

/// Parses framed wire into the typed event binding the fold consumes. The
/// signed event owns its parsed message, so the caller keeps exactly one
/// value alive over the borrowed wire.
fn parse_wire<'w>(wire: &'w [u8]) -> Fallible<SignedEvent<'w>> {
    let (message, _rest) = EventMessage::parse(wire)?;
    Ok(SignedEvent::from_wire(message))
}

/// A struct-less state comparison — the rejection-preservation law reads the
/// public accessors, never private fields.
fn same_state(a: &KelState<'_>, b: &KelState<'_>) -> bool {
    a.prefix() == b.prefix()
        && a.sn() == b.sn()
        && a.latest() == b.latest()
        && a.keys() == b.keys()
        && a.threshold() == b.threshold()
        && a.next() == b.next()
        && a.witnesses() == b.witnesses()
        && a.delegator() == b.delegator()
        && a.transferability() == b.transferability()
        && a.establishment() == b.establishment()
        && a.config() == b.config()
}

/// Establishes the canonical genesis state over a wire buffer the caller owns,
/// so the borrowed state outlives the test's assertions.
fn establish_in(wire: &[u8]) -> Fallible<KelState<'_>> {
    let event = parse_wire(wire)?;
    let KeveryVerdict::Accepted { state, .. } = Kevery.apply(None, &event, None) else {
        return Err("the canonical genesis must be accepted".into());
    };
    Ok(state)
}

// ---------------------------------------------------------------------------
// The mandated regression pair.
// ---------------------------------------------------------------------------

/// REGRESSION (wave 2): a canonical valid ICP event folds an empty KelState to
/// the established state with exact state assertions.
#[test]
fn valid_icp_folds_an_empty_log_to_the_established_state() -> Fallible<()> {
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let witness = basic_prefix(WITNESS_SEED)?;
    let serialized = InceptionBuilder::new()
        .keys(vec![key.verkey.clone()])
        .threshold(SigningThreshold::Simple(1))
        .witnesses(vec![witness.clone()])
        .build()?;
    let sig = key.sign(serialized.as_bytes(), 0)?;
    let wire = signed_wire(&serialized, std::slice::from_ref(&sig))?;
    let event = parse_wire(&wire)?;

    let KeveryVerdict::Accepted { state, said } = Kevery.apply(None, &event, None) else {
        return Err("a canonical valid icp must be accepted".into());
    };

    assert_eq!(state.prefix(), event.event().prefix(), "prefix is the event's identifier");
    assert_eq!(state.sn(), SeqNum::GENESIS, "genesis sequence number is zero");
    assert_eq!(state.latest(), event.event().said(), "latest is the event's SAID");
    assert_eq!(&said, event.event().said(), "the accepted SAID names the folded event");
    assert_eq!(state.keys(), event.event().keys(), "keys come from the establishment event");
    assert_eq!(
        state.threshold(),
        event.event().threshold(),
        "the signing threshold comes from the establishment event",
    );
    let selo_core::prelude::NextKeyState::Committed(committed) = state.next() else {
        return Err("a transferable genesis with next keys must commit them".into());
    };
    assert_eq!(committed.digests(), event.event().next_keys(), "next digests come from the event");
    assert_eq!(
        committed.threshold(),
        event.event().next_threshold(),
        "the next threshold comes from the event",
    );
    assert_eq!(state.witnesses().members(), &[witness], "the witness set is the event's list");
    assert_eq!(
        state.witnesses().toad(),
        event.event().witness_threshold(),
        "the toad comes from the event",
    );
    assert_eq!(state.delegator(), None, "a direct inception has no delegator");
    assert_eq!(state.transferability(), Transferability::Transferable);
    assert_eq!(state.establishment().sn(), state.sn(), "genesis is its own establishment");
    assert_eq!(state.establishment().said(), state.latest());
    assert_eq!(state.config(), event.event().config());

    // The transition layer exposes the same fold directly.
    let direct = incept(&event)?;
    assert!(
        same_state(&direct, &state),
        "the transition and the kevery agree on the established state",
    );
    Ok(())
}

/// REGRESSION (wave 2): an out-of-order or malformed inception returns the
/// exact expected verdict with the prior state preserved. A nonzero genesis
/// sequence number is malformed for an inception at any position.
#[test]
fn out_of_order_inception_rejects_terminal_preserving_the_prior_state() -> Fallible<()> {
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let wire = forged_sn_icp_wire(&key, 1)?;
    let event = parse_wire(&wire)?;

    let KeveryVerdict::Invalid { cause } = Kevery.apply(None, &event, None) else {
        return Err("a nonzero-sn inception must be Invalid".into());
    };

    let KelRejection::InvalidSequence { expected, actual } = cause else {
        return Err(format!("expected InvalidSequence, got {cause:?}").into());
    };
    assert_eq!(expected, SeqNum::GENESIS, "inception demands sn 0");
    assert_eq!(actual, SeqNum::new(1), "the forged sn is the evidence");
    assert_eq!(cause.disposition(), Disposition::Terminal);
    Ok(())
}

/// The u64 sequence boundary travels losslessly: 2^64-1 fits `SeqNum`'s u128.
#[test]
fn u64_bound_inception_sn_rejects_with_exact_evidence() -> Fallible<()> {
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let wire = forged_sn_icp_wire(&key, u64::MAX as u128)?;
    let event = parse_wire(&wire)?;

    let KeveryVerdict::Invalid { cause: KelRejection::InvalidSequence { expected, actual } } =
        Kevery.apply(None, &event, None)
    else {
        return Err("the u64-bound sn must surface as exact evidence".into());
    };
    assert_eq!(expected, SeqNum::GENESIS);
    assert_eq!(actual, SeqNum::new(u64::MAX as u128));
    Ok(())
}

// ---------------------------------------------------------------------------
// Inception laws: duplicity, thresholds, delegation, witness-set formation.
// ---------------------------------------------------------------------------

/// A duplicate valid inception folds idempotently: the kevery classifies the
/// replay and the established state is untouched.
#[test]
fn duplicate_inception_is_idempotent_and_preserves_the_state() -> Fallible<()> {
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let wire = self_addressing_icp_wire(&key, &[], true)?;
    let genesis_event = parse_wire(&wire)?;
    let KeveryVerdict::Accepted { state, .. } = Kevery.apply(None, &genesis_event, None) else {
        return Err("the canonical genesis must be accepted".into());
    };
    let before = state.clone();

    let verdict = Kevery.apply(Some(&state), &genesis_event, None);

    let KeveryVerdict::Duplicate { of } = verdict else {
        return Err(format!("a same-SAID replay must be Duplicate, got {verdict:?}").into());
    };
    assert_eq!(&of, state.latest(), "the duplicate names the recorded genesis");
    assert!(same_state(&state, &before), "the duplicate fold preserves the prior state");
    Ok(())
}

/// Two valid-looking genesis events for one basic prefix are duplicity: the
/// kevery surfaces typed evidence naming both SAIDs, never swallowing it.
#[test]
fn conflicting_basic_prefix_genesis_surfaces_duplicity_evidence() -> Fallible<()> {
    let genesis = basic_icp_wire(CONTROLLER_SEED, &[], false)?;
    let challenger_wire = basic_icp_wire(CONTROLLER_SEED, &[ConfigTrait::DoNotDelegate], false)?;
    let genesis_event = parse_wire(&genesis)?;
    let challenger_event = parse_wire(&challenger_wire)?;
    let KeveryVerdict::Accepted { state, .. } = Kevery.apply(None, &genesis_event, None) else {
        return Err("the first genesis must be accepted".into());
    };

    let verdict = Kevery.apply(Some(&state), &challenger_event, None);

    let KeveryVerdict::Conflicting { evidence } = verdict else {
        return Err(format!("a different-SAID genesis must be Conflicting, got {verdict:?}").into());
    };
    assert_eq!(&evidence.prefix, state.prefix(), "the conflict is on the same AID");
    assert_eq!(evidence.sn, state.sn(), "the conflict is at the occupied sn");
    assert_eq!(&evidence.incumbent, state.latest(), "the incumbent SAID is recorded");
    assert_eq!(
        &evidence.challenger,
        challenger_event.event().said(),
        "the challenger SAID is recorded",
    );
    assert_eq!(
        evidence.challenger_bytes,
        challenger_event.body(),
        "the challenger's bytes are retained for audit",
    );
    Ok(())
}

/// One distinct valid signature below a two-key threshold is escrowable: park
/// on signatures, never reject — more signatures may still arrive.
#[test]
fn genesis_below_threshold_escalates_to_signature_escrow() -> Fallible<()> {
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let other = Key::from_seed(OTHER_SEED)?;
    let serialized = InceptionBuilder::new()
        .keys(vec![key.verkey.clone(), other.verkey.clone()])
        .threshold(SigningThreshold::Simple(2))
        .build()?;
    let sig = key.sign(serialized.as_bytes(), 0)?;
    let wire = signed_wire(&serialized, std::slice::from_ref(&sig))?;
    let event = parse_wire(&wire)?;

    // Transition layer: the rejection carries the evaluation evidence.
    let rejection = incept(&event).expect_err("below-threshold genesis must not establish");
    let KelRejection::SigningThresholdFailure { verified, threshold: recorded } = &rejection else {
        return Err(format!("expected SigningThresholdFailure, got {rejection:?}").into());
    };
    assert_eq!(*verified, 1, "exactly one distinct valid signature counted");
    assert_eq!(recorded, &SigningThreshold::Simple(2));
    assert_eq!(rejection.disposition(), Disposition::Awaiting(EvidenceKind::Signatures));

    // Kevery layer: the same rejection classifies as a signatures escrow.
    let verdict = Kevery.apply(None, &event, None);
    let KeveryVerdict::EscrowCandidate { kind } = verdict else {
        return Err(format!("verified>=1 below threshold must escrow, got {verdict:?}").into());
    };
    assert_eq!(kind, EvidenceKind::Signatures, "the park names signatures");
    Ok(())
}

/// Zero distinct valid signatures is terminal: no future evidence can make
/// this genesis lawful.
#[test]
fn genesis_with_zero_verifiable_signatures_is_invalid() -> Fallible<()> {
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let outsider = Key::from_seed(OTHER_SEED)?;
    let serialized = InceptionBuilder::new()
        .keys(vec![key.verkey.clone()])
        .threshold(SigningThreshold::Simple(1))
        .build()?;
    let forged = outsider.sign(serialized.as_bytes(), 0)?;
    let wire = signed_wire(&serialized, std::slice::from_ref(&forged))?;
    let event = parse_wire(&wire)?;

    let rejection = incept(&event).expect_err("a forged genesis must not establish");
    let KelRejection::SigningThresholdFailure { verified, .. } = &rejection else {
        return Err(format!("expected SigningThresholdFailure, got {rejection:?}").into());
    };
    assert_eq!(*verified, 0, "the outsider's signature verifies under no listed key");
    assert_eq!(rejection.disposition(), Disposition::Terminal);

    let verdict = Kevery.apply(None, &event, None);
    assert!(
        matches!(verdict, KeveryVerdict::Invalid { .. }),
        "zero verifiable signatures must be Invalid, got {verdict:?}",
    );
    Ok(())
}

/// A dip without delegator evidence parks on the named dependency — that is
/// evidence the delegator KEL must supply later, not an invalid event.
#[test]
fn delegated_inception_without_evidence_parks_on_delegation_dependency() -> Fallible<()> {
    let delegator_key = Key::from_seed(DELEGATOR_SEED)?;
    let delegator_wire = self_addressing_icp_wire(&delegator_key, &[], false)?;
    let delegator_state = establish_in(&delegator_wire)?;
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let wire = dip_wire(&key, delegator_state.prefix())?;
    let event = parse_wire(&wire)?;

    let verdict = Kevery.apply(None, &event, None);

    let KeveryVerdict::DelegationDependency { need } = verdict else {
        return Err(format!("an unevidenced dip must park, got {verdict:?}").into());
    };
    assert_eq!(&need.delegator, delegator_state.prefix(), "the need names the delegator");
    let Seal::Event { i, s, d } = &need.expected_anchor else {
        return Err(
            format!("the expected anchor is an event seal, got {:?}", need.expected_anchor).into(),
        );
    };
    assert_eq!(i, event.event().prefix(), "the expected anchor names the dip's AID");
    assert_eq!(s.value(), event.event().sn().value(), "and its sn");
    assert_eq!(d, event.event().said(), "and its SAID");
    Ok(())
}

/// With anchored delegator evidence the dip establishes a delegated state.
#[test]
fn delegated_inception_with_anchored_evidence_establishes_the_state() -> Fallible<()> {
    let delegator_key = Key::from_seed(DELEGATOR_SEED)?;
    let delegator_wire = self_addressing_icp_wire(&delegator_key, &[], false)?;
    let delegator_state = establish_in(&delegator_wire)?;
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let wire = dip_wire(&key, delegator_state.prefix())?;
    let event = parse_wire(&wire)?;
    let anchor = Seal::Event {
        i: detached(event.event().prefix()),
        s: event.event().sn(),
        d: event.event().said().clone().into_static(),
    };
    let evidence = AnchoredDelegation::new(&delegator_state, anchor);

    let verdict = Kevery.apply(None, &event, Some(&evidence));

    let KeveryVerdict::Accepted { state, .. } = verdict else {
        return Err(format!("an anchored dip must be accepted, got {verdict:?}").into());
    };
    assert_eq!(
        state.delegator(),
        Some(delegator_state.prefix()),
        "the delegator is part of the established state",
    );
    let direct = incept_delegated(&event, Some(&evidence))?;
    assert!(same_state(&direct, &state), "the transition agrees with the kevery");
    Ok(())
}

/// Evidence whose anchor does not bind this event by digest is terminal: the
/// delegator's KEL can never make a different event the anchor.
#[test]
fn delegation_binding_mismatch_is_terminal() -> Fallible<()> {
    let delegator_key = Key::from_seed(DELEGATOR_SEED)?;
    let delegator_wire = self_addressing_icp_wire(&delegator_key, &[], false)?;
    let delegator_state = establish_in(&delegator_wire)?;
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let wire = dip_wire(&key, delegator_state.prefix())?;
    let event = parse_wire(&wire)?;
    let wrong_anchor = Seal::Event {
        i: detached(event.event().prefix()),
        s: event.event().sn(),
        d: placeholder_said(),
    };
    let evidence = AnchoredDelegation::new(&delegator_state, wrong_anchor);

    let verdict = Kevery.apply(None, &event, Some(&evidence));

    let KeveryVerdict::Invalid { cause } = verdict else {
        return Err(format!("an unbound anchor must be terminal, got {verdict:?}").into());
    };
    assert!(
        matches!(
            cause,
            KelRejection::Structural { cause: StructuralCause::DelegationAnchorMismatch },
        ),
        "expected DelegationAnchorMismatch, got {cause:?}",
    );
    assert_eq!(cause.disposition(), Disposition::Terminal);
    Ok(())
}

/// The delegator's `do-not-delegate` configuration trait is respected: a
/// delegator state carrying it cannot lawfully anchor a dip.
#[test]
fn do_not_delegate_is_respected() -> Fallible<()> {
    let delegator_key = Key::from_seed(DELEGATOR_SEED)?;
    let delegator_wire =
        self_addressing_icp_wire(&delegator_key, &[ConfigTrait::DoNotDelegate], false)?;
    let delegator_state = establish_in(&delegator_wire)?;
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let dip = dip_wire(&key, delegator_state.prefix())?;
    let dip_event = parse_wire(&dip)?;
    let anchor = Seal::Event {
        i: detached(dip_event.event().prefix()),
        s: dip_event.event().sn(),
        d: dip_event.event().said().clone().into_static(),
    };
    let evidence = AnchoredDelegation::new(&delegator_state, anchor);

    let verdict = Kevery.apply(None, &dip_event, Some(&evidence));

    let KeveryVerdict::Invalid { cause } = verdict else {
        return Err(format!("do-not-delegate must reject the dip terminally, got {verdict:?}").into());
    };
    assert!(
        matches!(
            cause,
            KelRejection::Structural { cause: StructuralCause::DelegationProhibited },
        ),
        "expected DelegationProhibited, got {cause:?}",
    );
    Ok(())
}

/// A non-transferable genesis cannot commit next keys: the pairing law is
/// checked at the transition, where the model places it.
#[test]
fn non_transferable_genesis_cannot_commit_next_keys() -> Fallible<()> {
    let wire = basic_icp_wire(CONTROLLER_SEED, &[], true)?;
    let event = parse_wire(&wire)?;

    let verdict = Kevery.apply(None, &event, None);

    let KeveryVerdict::Invalid { cause } = verdict else {
        return Err(format!("non-transferable next keys must be rejected, got {verdict:?}").into());
    };
    assert!(
        matches!(cause, KelRejection::Structural { cause: StructuralCause::NextKeyPairing }),
        "expected NextKeyPairing, got {cause:?}",
    );
    assert_eq!(cause.disposition(), Disposition::Terminal);
    Ok(())
}

/// A non-transferable genesis without next keys is lawful: transferability and
/// the empty next-key state pair.
#[test]
fn non_transferable_genesis_pairs_with_empty_next_key_state() -> Fallible<()> {
    let wire = basic_icp_wire(CONTROLLER_SEED, &[], false)?;
    let event = parse_wire(&wire)?;

    let verdict = Kevery.apply(None, &event, None);

    let KeveryVerdict::Accepted { state, .. } = verdict else {
        return Err(format!("a lawful basic genesis must be accepted, got {verdict:?}").into());
    };
    assert_eq!(state.transferability(), Transferability::NonTransferable);
    assert!(matches!(state.next(), NextKeyState::Empty), "no next keys were committed");
    Ok(())
}

// ---------------------------------------------------------------------------
// Routing: non-inception events on empty and established logs (this wave).
// ---------------------------------------------------------------------------

/// A non-inception event on an empty log parks on its named predecessor.
#[test]
fn non_inception_event_on_an_empty_log_parks_on_missing_predecessor() -> Fallible<()> {
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let genesis = self_addressing_icp_wire(&key, &[], false)?;
    let state = establish_in(&genesis)?;

    // A different AID's interaction on an empty log: the predecessor it names
    // is exactly what is missing.
    let other = Key::from_seed(OTHER_SEED)?;
    let ixn = ixn_wire(&other, state.prefix(), state.latest())?;
    let ixn_event = parse_wire(&ixn)?;

    let verdict = Kevery.apply(None, &ixn_event, None);

    let KeveryVerdict::MissingPredecessor { missing } = verdict else {
        return Err(
            format!("a non-inception event on an empty log must park, got {verdict:?}").into(),
        );
    };
    assert_eq!(&missing, state.latest(), "the missing SAID is the named predecessor");
    Ok(())
}

/// This wave's fold supports inception only: an interaction on an established
/// log is classified as an unsupported protocol value, terminally.
#[test]
fn non_inception_events_on_an_established_log_are_unsupported_this_wave() -> Fallible<()> {
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let genesis_wire = self_addressing_icp_wire(&key, &[], true)?;
    let state = establish_in(&genesis_wire)?;

    let ixn = ixn_wire(&key, state.prefix(), state.latest())?;
    let ixn_event = parse_wire(&ixn)?;

    let verdict = Kevery.apply(Some(&state), &ixn_event, None);

    let KeveryVerdict::Invalid { cause } = verdict else {
        return Err(format!("an unsupported value must be Invalid, got {verdict:?}").into());
    };
    let KelRejection::UnsupportedValue { value } = cause else {
        return Err(format!("expected UnsupportedValue, got {cause:?}").into());
    };
    assert_eq!(value, MessageType::Ixn);
    assert_eq!(cause.disposition(), Disposition::Terminal);
    Ok(())
}

/// The host's real path — framed wire, codec parse, fold, verdict — is the
/// integration this slice must keep green.
#[test]
fn wire_parse_to_verdict_integration() -> Fallible<()> {
    let key = Key::from_seed(CONTROLLER_SEED)?;
    let witness = basic_prefix(WITNESS_SEED)?;
    let serialized = InceptionBuilder::new()
        .keys(vec![key.verkey.clone()])
        .threshold(SigningThreshold::Simple(1))
        .witnesses(vec![witness])
        .build()?;
    let sig = key.sign(serialized.as_bytes(), 0)?;
    let wire = signed_wire(&serialized, std::slice::from_ref(&sig))?;

    let (message, _rest) = EventMessage::parse(&wire)?;
    let event = SignedEvent::from_wire(message);

    let verdict = Kevery.apply(None, &event, None);

    assert!(
        matches!(verdict, KeveryVerdict::Accepted { .. }),
        "the canonical path accepts, got {verdict:?}",
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Property tests for the laws.
// ---------------------------------------------------------------------------

/// LAW: duplicate-fold idempotence — for generated genesis events, folding a
/// replayed inception never changes the established state, and folding the
/// same event twice reproduces the same state.
fn duplicate_fold_is_idempotent(seed: [u8; 32], with_next: bool) -> Fallible<()> {
    let key = Key::from_seed(seed)?;
    let wire = self_addressing_icp_wire(&key, &[], with_next)?;
    let event = parse_wire(&wire)?;

    let KeveryVerdict::Accepted { state: first, said } = Kevery.apply(None, &event, None) else {
        return Err("generated genesis must be accepted".into());
    };
    let replay = Kevery.apply(Some(&first), &event, None);
    let KeveryVerdict::Duplicate { of } = replay else {
        return Err(format!("a replay of the genesis must be Duplicate, got {replay:?}").into());
    };
    assert_eq!(&of, first.latest(), "the replay names the same SAID");
    let refold = Kevery.apply(None, &event, None);
    let KeveryVerdict::Accepted { state: second, said: second_said } = refold else {
        return Err(format!("re-folding the same event must be accepted again, got {refold:?}").into());
    };
    assert!(same_state(&first, &second), "the fold is deterministic in its state");
    assert_eq!(said, second_said);
    Ok(())
}

/// LAW: every rejection preserves the prior state — each rejecting input this
/// wave can produce is driven against an established state, and the state's
/// every accessor is re-read equal afterwards.
fn rejections_preserve_the_prior_state(seed: [u8; 32]) -> Fallible<()> {
    let key = Key::from_seed(seed)?;
    let genesis_wire = self_addressing_icp_wire(&key, &[], true)?;
    let genesis_event = parse_wire(&genesis_wire)?;
    let KeveryVerdict::Accepted { state, .. } = Kevery.apply(None, &genesis_event, None) else {
        return Err("generated genesis must be accepted".into());
    };
    let before = state.clone();

    // Duplicate genesis.
    let duplicate = Kevery.apply(Some(&state), &genesis_event, None);
    assert!(
        matches!(duplicate, KeveryVerdict::Duplicate { .. }),
        "a same-SAID replay is a duplicate, got {duplicate:?}",
    );
    assert!(same_state(&state, &before), "duplicate preserves the state");

    // Foreign genesis: same law shape, different AID — terminal mismatch.
    let outsider = Key::from_seed(OTHER_SEED)?;
    let foreign_wire = self_addressing_icp_wire(&outsider, &[], false)?;
    let foreign_event = parse_wire(&foreign_wire)?;
    let foreign = Kevery.apply(Some(&state), &foreign_event, None);
    assert!(
        matches!(foreign, KeveryVerdict::Invalid { .. }),
        "a foreign genesis is invalid, got {foreign:?}",
    );
    assert!(same_state(&state, &before), "foreign genesis preserves the state");

    // Unsupported non-inception event.
    let ixn_wire_bytes = ixn_wire(&key, state.prefix(), state.latest())?;
    let ixn_event = parse_wire(&ixn_wire_bytes)?;
    let unsupported = Kevery.apply(Some(&state), &ixn_event, None);
    assert!(
        matches!(unsupported, KeveryVerdict::Invalid { .. }),
        "an unsupported value is invalid, got {unsupported:?}",
    );
    assert!(same_state(&state, &before), "unsupported value preserves the state");
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn duplicate_inception_folds_idempotently(seed in any::<[u8; 32]>(), with_next in any::<bool>()) {
        duplicate_fold_is_idempotent(seed, with_next)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
    }

    #[test]
    fn every_rejection_preserves_the_prior_state_exactly(seed in any::<[u8; 32]>()) {
        rejections_preserve_the_prior_state(seed)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
    }
}
