//! Deterministic controller and witness keys, the signed key events of one identifier, and a
//! witness-side log that decides each submission and folds what was decided.
#![allow(
    dead_code,
    reason = "each integration test binary uses a different subset of these fixtures"
)]

use std::error::Error;
use std::num::NonZeroU32;

use bytes::Bytes;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::{Number, Siger};
use cesr::crypto::{SignatureAlgorithm, SigningKeyMaterial, digest};
use cesr_stream::group::{ControllerIdxSigs, WitnessIdxSigs};
use keri_codec::{
    DelegatedInceptionBuilder, DelegatedRotationBuilder, InceptionBuilder, InteractionBuilder,
    RotationBuilder, SerializedEvent,
};
use keri_events::{BasicPrefix, ConfigTrait, Digest, Said, Seal, SigningThreshold, VerifyingKey};
use mnesis::{AggregateState, Events, Handle};
use selo_actors::{
    CommittedKelRecord, DelegationAnchor, KelAggregateState, KelEntity, KelEventLimit,
    KelLedgerEvent, KelRejection, SubmitKelEvent, WitnessAdmissionPolicy,
};
use selo_core::{
    CesrFrame, ControllerAid, EventSaid, InfraNodeAid, KeyAlgorithm, KeyTransferability,
    PreVerifiedEvent, SecretSeed, SequenceNo, Signer, SoftwareKeyPair,
};
use selo_verify::{VerificationPolicy, Verifier};

pub(crate) type FixtureError = Box<dyn Error>;

/// Most events the fixture log keeps unless a test sets its own limit.
const ROOMY_EVENT_LIMIT: NonZeroU32 = NonZeroU32::MAX;

/// One controller signing key with its transferable verifying key and the
/// `BLAKE3-512` pre-rotation commitment to it.
pub(crate) struct ControllerKey {
    signing: SigningKeyMaterial,
    pub(crate) verifying: VerifyingKey<'static>,
    pub(crate) commitment: Digest<'static>,
}

/// Derive an Ed25519 controller key from a seed filled with `seed_byte`.
pub(crate) fn controller_key(seed_byte: u8) -> Result<ControllerKey, FixtureError> {
    let algorithm = SignatureAlgorithm::Ed25519;
    let seed = vec![seed_byte; algorithm.seed_len()];
    let signing = SigningKeyMaterial::from_seed(algorithm, &seed)?;
    let verifying = VerifyingKey::from_matter(signing.verfer(algorithm.verkey_code())?);
    let commitment = Digest::from_matter(digest(DigestCode::Blake3_512, &verifying.to_qb64b())?);
    Ok(ControllerKey {
        signing,
        verifying,
        commitment,
    })
}

impl ControllerKey {
    /// This key's signature over `bytes`, indexed at its place `index` in the key list.
    pub(crate) fn sign_indexed(
        &self,
        bytes: &[u8],
        index: u32,
    ) -> Result<Siger<'static>, FixtureError> {
        Ok(self.signing.sign_indexed(bytes, index, IndexMode::Both)?)
    }
}

/// One witness node: its non-transferable identifier and the key behind it.
pub(crate) struct WitnessKey {
    pair: SoftwareKeyPair,
    pub(crate) aid: InfraNodeAid,
}

/// Derive the non-transferable Ed25519 key pair of a witness from a seed filled with
/// `seed_byte`.
pub(crate) fn witness_pair(seed_byte: u8) -> Result<SoftwareKeyPair, FixtureError> {
    let mut seed = [seed_byte; 32];
    Ok(SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        SecretSeed::from_bytes(&mut seed)?,
    )?)
}

/// Derive an Ed25519 witness from a seed filled with `seed_byte`.
pub(crate) fn witness_key(seed_byte: u8) -> Result<WitnessKey, FixtureError> {
    let pair = witness_pair(seed_byte)?;
    let aid = InfraNodeAid::new(pair.basic_prefix())?;
    Ok(WitnessKey { pair, aid })
}

impl WitnessKey {
    /// The witness's prefix, as an event's witness list names it.
    pub(crate) fn prefix(&self) -> BasicPrefix<'static> {
        self.aid.as_basic_prefix().clone()
    }

    /// This witness's receipt of `event`, indexed at its place `index` in the
    /// witness set governing the event.
    pub(crate) fn receipt(
        &self,
        event: &SerializedEvent,
        index: u32,
    ) -> Result<Siger<'static>, FixtureError> {
        Ok(self.pair.sign_indexed(event.as_bytes(), index, None)?)
    }
}

/// The witnesses an establishment event declares and how many must receipt it.
#[derive(Clone)]
pub(crate) struct WitnessSet {
    pub(crate) witnesses: Vec<BasicPrefix<'static>>,
    pub(crate) threshold: u32,
}

impl WitnessSet {
    /// No witnesses, so nothing to receipt.
    pub(crate) const fn none() -> Self {
        Self {
            witnesses: Vec::new(),
            threshold: 0,
        }
    }

    /// `witnesses`, of which `threshold` must receipt.
    pub(crate) fn of(witnesses: &[&WitnessKey], threshold: u32) -> Self {
        Self {
            witnesses: witnesses.iter().map(|witness| witness.prefix()).collect(),
            threshold,
        }
    }
}

/// Single-key, single-commitment transferable inception declaring `witnesses`.
pub(crate) fn inception(
    current: &ControllerKey,
    next: &ControllerKey,
    witnesses: WitnessSet,
) -> Result<SerializedEvent, FixtureError> {
    Ok(InceptionBuilder::new()
        .keys(vec![current.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(witnesses.witnesses)
        .witness_threshold(witnesses.threshold)
        .build()?)
}

/// Single-key inception declaring `witnesses` whose identifier refuses to delegate.
pub(crate) fn inception_forbidding_delegation(
    current: &ControllerKey,
    next: &ControllerKey,
    witnesses: WitnessSet,
) -> Result<SerializedEvent, FixtureError> {
    Ok(InceptionBuilder::new()
        .keys(vec![current.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(witnesses.witnesses)
        .witness_threshold(witnesses.threshold)
        .config(vec![ConfigTrait::DoNotDelegate])
        .build()?)
}

/// Single-key inception delegated by `delegator`, declaring `witnesses`.
pub(crate) fn delegated_inception(
    delegator: &ControllerAid,
    current: &ControllerKey,
    next: &ControllerKey,
    witnesses: WitnessSet,
) -> Result<SerializedEvent, FixtureError> {
    Ok(
        DelegatedInceptionBuilder::new(delegator.as_identifier().clone())
            .keys(vec![current.verifying.clone()])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![next.commitment.clone()])
            .next_threshold(SigningThreshold::Simple(1))
            .witnesses(witnesses.witnesses)
            .witness_threshold(witnesses.threshold)
            .build()?,
    )
}

/// Single-key delegated rotation built from `spec`.
pub(crate) fn delegated_rotation(spec: RotationSpec<'_>) -> Result<SerializedEvent, FixtureError> {
    Ok(DelegatedRotationBuilder::new()
        .prefix(spec.subject.as_identifier().clone())
        .prior_event_said(spec.prior.clone())
        .keys(vec![spec.revealed.verifying.clone()])
        .prior_witnesses(spec.prior_witnesses)
        .sn(spec.sn)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![spec.next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witness_removals(spec.removed_witnesses)
        .witness_threshold(spec.witness_threshold)
        .build()?)
}

/// Event seal by which a delegator approves `delegated`, the event of `subject` at `sn`.
pub(crate) fn event_seal(
    delegated: &SerializedEvent,
    subject: &ControllerAid,
    sn: u128,
) -> Seal<'static> {
    Seal::Event {
        i: subject.as_identifier().clone(),
        s: Number::new(sn),
        d: delegated.said().clone(),
    }
}

/// `frame` bound to its coordinate, as a witness holds a submitted event of an identifier
/// it knows to be delegated by `known_delegator`.
pub(crate) fn pre_verified(
    frame: &CesrFrame,
    known_delegator: Option<&ControllerAid>,
) -> Result<PreVerifiedEvent, FixtureError> {
    let parsed =
        Verifier::new(VerificationPolicy::standard()).parse_event_frame(frame.shared().clone())?;
    Ok(PreVerifiedEvent::admit(parsed, known_delegator.cloned())?)
}

/// Inception held by both `holders`, each of whom must sign, declaring `witnesses`.
pub(crate) fn jointly_held_inception(
    holders: [&ControllerKey; 2],
    next: &ControllerKey,
    witnesses: WitnessSet,
) -> Result<SerializedEvent, FixtureError> {
    Ok(InceptionBuilder::new()
        .keys(holders.map(|holder| holder.verifying.clone()).to_vec())
        .threshold(SigningThreshold::Simple(2))
        .next_keys(vec![next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(witnesses.witnesses)
        .witness_threshold(witnesses.threshold)
        .build()?)
}

/// Interaction at `sn` chained onto `prior`, anchoring `anchors`.
pub(crate) fn interaction(
    prior: &SerializedEvent,
    subject: &ControllerAid,
    sn: u128,
    anchors: Vec<Seal<'static>>,
) -> Result<SerializedEvent, FixtureError> {
    Ok(InteractionBuilder::new()
        .prefix(subject.as_identifier().clone())
        .prior_event_said(prior.said().clone())
        .sn(sn)
        .anchors(anchors)
        .build()?)
}

/// What one single-key rotation reveals, commits to, and does to the witness set.
pub(crate) struct RotationSpec<'a> {
    pub(crate) subject: &'a ControllerAid,
    pub(crate) prior: &'a Said<'static>,
    pub(crate) sn: u128,
    pub(crate) revealed: &'a ControllerKey,
    pub(crate) next: &'a ControllerKey,
    pub(crate) prior_witnesses: Vec<BasicPrefix<'static>>,
    pub(crate) removed_witnesses: Vec<BasicPrefix<'static>>,
    pub(crate) witness_threshold: u32,
}

/// Single-key rotation built from `spec`.
pub(crate) fn rotation(spec: RotationSpec<'_>) -> Result<SerializedEvent, FixtureError> {
    Ok(RotationBuilder::new()
        .prefix(spec.subject.as_identifier().clone())
        .prior_event_said(spec.prior.clone())
        .keys(vec![spec.revealed.verifying.clone()])
        .prior_witnesses(spec.prior_witnesses)
        .sn(spec.sn)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![spec.next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witness_removals(spec.removed_witnesses)
        .witness_threshold(spec.witness_threshold)
        .build()?)
}

/// Digest seal over `payload`, used to make two interactions at one `sn` differ.
pub(crate) fn digest_seal(payload: &[u8]) -> Result<Seal<'static>, FixtureError> {
    Ok(Seal::Digest {
        d: Said::from_matter(digest(DigestCode::Blake3_256, payload)?),
    })
}

/// The identifier `inception` incepts.
pub(crate) fn subject_of(inception: &SerializedEvent) -> ControllerAid {
    ControllerAid::incepted_by(&EventSaid::new(inception.said().clone()))
}

/// `event` framed with one controller signature by `signer` at key index `index` with
/// explicit `mode` (`Both` or `CurrentOnly`) and witness receipts `receipts`.
pub(crate) fn signed_frame_at(
    event: &SerializedEvent,
    signer: &ControllerKey,
    index: u32,
    mode: IndexMode,
    receipts: &[Siger<'static>],
) -> Result<CesrFrame, FixtureError> {
    let signature = signer.signing.sign_indexed(event.as_bytes(), index, mode)?;
    let signatures = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&signature))?;
    let witnessed = (!receipts.is_empty())
        .then(|| WitnessIdxSigs::from_indexed_signatures(receipts))
        .transpose()?;
    let wire = event.frame_v1(&signatures, witnessed.as_ref())?;
    Ok(CesrFrame::new(Bytes::from(wire))?)
}

/// `event` framed with one controller signature by `signer` at key index `0`
/// and the witness receipts `receipts`.
pub(crate) fn signed_frame(
    event: &SerializedEvent,
    signer: &ControllerKey,
    receipts: &[Siger<'static>],
) -> Result<CesrFrame, FixtureError> {
    signed_frame_at(event, signer, 0, IndexMode::Both, receipts)
}

/// The record a witness commits for `event` at `sn`, carried as `frame`.
pub(crate) fn committed_record(
    event: &SerializedEvent,
    sn: u128,
    frame: &CesrFrame,
) -> CommittedKelRecord {
    CommittedKelRecord {
        sn: SequenceNo::new(sn),
        event_said: EventSaid::new(event.said().clone()),
        frame: frame.clone(),
    }
}

/// One identifier's log as one witness keeps it: every submission is decided by
/// the aggregate and the decided events are folded into its state.
pub(crate) struct WitnessedLog {
    pub(crate) state: KelAggregateState,
    subject: ControllerAid,
    witness: InfraNodeAid,
    admission: WitnessAdmissionPolicy,
    event_limit: KelEventLimit,
}

impl WitnessedLog {
    /// The empty log of `subject` as `witness` keeps it under `admission`.
    pub(crate) fn new(
        subject: ControllerAid,
        witness: &WitnessKey,
        admission: WitnessAdmissionPolicy,
    ) -> Self {
        Self {
            state: KelAggregateState::initial(),
            subject,
            witness: witness.aid.clone(),
            admission,
            event_limit: KelEventLimit::new(ROOMY_EVENT_LIMIT),
        }
    }

    /// This log, keeping at most `events` events.
    pub(crate) const fn keeping_at_most(mut self, events: NonZeroU32) -> Self {
        self.event_limit = KelEventLimit::new(events);
        self
    }

    /// Decide `frame` with nothing of a delegator's log and fold what was decided; the events
    /// decided, in order.
    pub(crate) fn submit(
        &mut self,
        frame: &CesrFrame,
    ) -> Result<Vec<KelLedgerEvent>, KelRejection> {
        self.submit_delegated(frame, None)
    }

    /// Decide `frame` with what the witness holds of its delegator's log and fold what was
    /// decided; the events decided, in order.
    pub(crate) fn submit_delegated(
        &mut self,
        frame: &CesrFrame,
        delegation_anchor: Option<DelegationAnchor>,
    ) -> Result<Vec<KelLedgerEvent>, KelRejection> {
        let decided = KelEntity::handle(
            &self.state,
            SubmitKelEvent {
                subject: self.subject.clone(),
                frame: frame.clone(),
                witness: self.witness.clone(),
                admission: self.admission,
                event_limit: self.event_limit,
                delegation_anchor,
            },
        )?;
        let events: Vec<KelLedgerEvent> = decided.iter().flat_map(Events::iter).cloned().collect();
        self.replay(&events);
        Ok(events)
    }

    /// Fold `events` into the log as a store replaying them would.
    pub(crate) fn replay(&mut self, events: &[KelLedgerEvent]) {
        let state = std::mem::replace(&mut self.state, KelAggregateState::initial());
        self.state = events.iter().fold(state, KelAggregateState::apply);
    }
}
