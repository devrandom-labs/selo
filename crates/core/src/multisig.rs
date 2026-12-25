//! Collects the signatures of a multisig group over one key event.
//!
//! A participant proposes the event, every co-signer signs the same bytes, and
//! [`MultisigCoordinator`] frames the event once the signatures it has checked meet the
//! group's thresholds.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use bytes::Bytes;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Siger;
use cesr_stream::group::ControllerIdxSigs;
use keri::{Authority, Commitment, KeyState};
use keri_codec::{
    CodecError, DelegatedInceptionBuilder, DelegatedRotationBuilder, Deserialize as _,
    InceptionBuilder, InteractionBuilder, RotationBuilder, SerializedEvent,
};
use keri_events::{
    BasicPrefix, Digest, Identifier, KeriEvent, MessageType, Seal, SigningThreshold,
    ThresholdBitmask, ThresholdVerdict, VerifyingKey,
};
use selo_verify::{DEFAULT_CESR_FRAME_LIMITS, EventCoordinate, VerifiedKel};

use crate::error::FrameValidationError;
use crate::identifiers::{SequenceNo, identifier_qb64};
use crate::{CesrFrame, WakeClass};

/// One member of a multisig group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultisigParticipant {
    /// Key the member signs with from this event on.
    pub verifying_key: VerifyingKey<'static>,
    /// `BLAKE3-512` commitment to the member's next key.
    pub next_key_digest: Digest<'static>,
}

/// What a co-signer needs to review and sign a proposed event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultisigCoSignNotice {
    /// Event being signed, which names the ceremony.
    pub coordinate: EventCoordinate,
    /// Exact bytes to sign.
    pub canonical_event_bytes: Vec<u8>,
    /// Always [`WakeClass::UserActionRequired`]: a person has to approve.
    pub wake_class: WakeClass,
}

/// Where a ceremony stands after a share was accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MultisigProgress {
    /// The thresholds are not met yet.
    AwaitingQuorum {
        /// Number of shares accepted so far.
        accepted_count: usize,
    },
    /// The thresholds are met and the ceremony is over.
    QuorumMet {
        /// The event with every accepted signature.
        assembled_frame: CesrFrame,
    },
}

/// Refusal of a proposal or of a signature share.
#[derive(Debug, thiserror::Error)]
pub enum MultisigError {
    /// The participants, their keys or their thresholds cannot form the proposed event.
    #[error("participant list or threshold is empty or inconsistent")]
    InvalidParticipants,
    /// The very same event was already proposed, or no ceremony is collecting shares for it.
    #[error("ceremony for coordinate already exists or does not exist")]
    UnknownOrDuplicateCeremony,
    /// Another event holds this identifier's sequence number, or the ceremony to withdraw is
    /// already complete. Signing two events at one number would be duplicity.
    #[error("conflicting or already-completed ceremony exists at this sequence number")]
    ConflictingCeremony,
    /// No key has this position.
    #[error("signer index {index} is out of bounds for active key list")]
    IndexOutOfBounds {
        /// Position the share claims.
        index: u32,
    },
    /// The signer already contributed a share.
    #[error("duplicate or conflicting signature share for signer index {index}")]
    DuplicateShare {
        /// Position the share claims.
        index: u32,
    },
    /// The share misstates which prior commitment its key opens.
    #[error("rotation share `ondex` contradicts prior next-key commitment parity")]
    PriorNextIndexMismatch,
    /// The key at the claimed position did not make this signature.
    #[error("cryptographic signature share failed verification")]
    InvalidSignatureShare,
    /// The event could not be built.
    #[error("codec or framing failure: {0}")]
    Codec(#[source] CodecError),
    /// The signed event could not be framed.
    #[error("frame validation failed: {0}")]
    Frame(#[source] FrameValidationError),
}

/// Inception of a multisig identifier.
#[derive(Clone, Debug)]
pub struct MultisigInceptionSpec {
    /// Members of the group.
    pub participants: Vec<MultisigParticipant>,
    /// Threshold over the signing keys.
    pub signing_threshold: SigningThreshold,
    /// Threshold over the next keys.
    pub next_threshold: SigningThreshold,
    /// Initial witnesses.
    pub witnesses: Vec<BasicPrefix<'static>>,
    /// Number of witness receipts required.
    pub witness_threshold: u32,
    /// Delegator, if the identifier is delegated.
    pub delegator: Option<Identifier<'static>>,
}

/// Rotation of a multisig identifier.
#[derive(Clone, Debug)]
pub struct MultisigRotationSpec<'a> {
    /// Log to extend.
    pub prior_kel: &'a VerifiedKel,
    /// Members after the rotation, in signing order.
    pub new_participants: Vec<MultisigParticipant>,
    /// Threshold over the new signing keys.
    pub new_signing_threshold: SigningThreshold,
    /// Threshold over the new next keys.
    pub new_next_threshold: SigningThreshold,
}

/// Runs any number of signing ceremonies, but one at most for each sequence number of an
/// identifier.
///
/// A completed ceremony keeps its place for as long as the coordinator lives, so no second
/// event can be signed at its number. The coordinator knows nothing of ceremonies that another
/// instance ran.
#[derive(Clone, Debug, Default)]
pub struct MultisigCoordinator {
    slots: BTreeMap<SlotKey, Slot>,
}

/// One sequence number of one identifier.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SlotKey {
    aid: String,
    sn: u128,
}

impl SlotKey {
    fn of(coordinate: &EventCoordinate) -> Self {
        Self {
            aid: identifier_qb64(coordinate.aid()),
            sn: coordinate.sn().value(),
        }
    }
}

/// The event that holds a sequence number.
#[derive(Clone, Debug)]
struct Slot {
    coordinate: EventCoordinate,
    kind: MessageType,
    stage: CeremonyStage,
}

#[derive(Clone, Debug)]
enum CeremonyStage {
    Collecting(Box<Ceremony>),
    Completed,
}

impl Slot {
    /// Judge whether the event `coordinate` of `kind` may take this slot over.
    ///
    /// Only an interaction that has no quorum yet gives way, and only to a rotation. A rotation
    /// may supersede an interaction in KERI's recovery rules too.
    fn yield_to(
        &self,
        coordinate: &EventCoordinate,
        kind: MessageType,
    ) -> Result<(), MultisigError> {
        if self.coordinate == *coordinate {
            return Err(MultisigError::UnknownOrDuplicateCeremony);
        }
        match (&self.stage, self.kind, kind) {
            (
                CeremonyStage::Collecting(_),
                MessageType::Ixn,
                MessageType::Rot | MessageType::Drt,
            ) => Ok(()),
            _ => Err(MultisigError::ConflictingCeremony),
        }
    }
}

impl MultisigCoordinator {
    /// Start without a ceremony.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Withdraw an unfinished ceremony at `coordinate` so another event may be proposed at its
    /// sequence number.
    ///
    /// The shares collected so far are dropped, but a co-signer who kept a copy still holds a
    /// valid signature over the withdrawn event.
    ///
    /// # Errors
    /// Returns [`MultisigError::ConflictingCeremony`] if a ceremony at that sequence number
    /// already reached quorum, and otherwise [`MultisigError::UnknownOrDuplicateCeremony`] if
    /// none matches `coordinate`.
    pub fn withdraw(&mut self, coordinate: &EventCoordinate) -> Result<(), MultisigError> {
        let key = SlotKey::of(coordinate);
        let slot = self
            .slots
            .get(&key)
            .ok_or(MultisigError::UnknownOrDuplicateCeremony)?;
        match &slot.stage {
            CeremonyStage::Completed => Err(MultisigError::ConflictingCeremony),
            CeremonyStage::Collecting(_) if slot.coordinate == *coordinate => {
                self.slots.remove(&key);
                Ok(())
            }
            CeremonyStage::Collecting(_) => Err(MultisigError::UnknownOrDuplicateCeremony),
        }
    }

    /// Propose the inception (`icp`, or `dip` under a delegator) of a group.
    ///
    /// If both thresholds are plain counts, participants are ordered by verifying key, so
    /// every member proposes the same event. A weight belongs to a position, so with a
    /// weighted threshold the given order stands.
    ///
    /// # Errors
    /// Returns [`MultisigError::InvalidParticipants`] if a key repeats, cannot rotate or lacks
    /// a `BLAKE3-512` commitment, or a threshold cannot be met,
    /// [`MultisigError::UnknownOrDuplicateCeremony`] if the event is already proposed or
    /// signed, and [`MultisigError::Codec`] if the event cannot be built.
    pub fn propose_inception(
        &mut self,
        spec: MultisigInceptionSpec,
    ) -> Result<MultisigCoSignNotice, MultisigError> {
        let mut participants = spec.participants;
        if let (SigningThreshold::Simple(_), SigningThreshold::Simple(_)) =
            (&spec.signing_threshold, &spec.next_threshold)
        {
            participants.sort_by_cached_key(|participant| participant.verifying_key.to_qb64());
        }
        let group = SigningGroup::new(participants, spec.signing_threshold, spec.next_threshold)?;
        let event = match spec.delegator {
            Some(delegator) => DelegatedInceptionBuilder::new(delegator)
                .keys(group.keys.clone())
                .threshold(group.threshold.clone())
                .next_keys(group.next_digests)
                .next_threshold(group.next_threshold)
                .witnesses(spec.witnesses)
                .witness_threshold(spec.witness_threshold)
                .build(),
            None => InceptionBuilder::new()
                .keys(group.keys.clone())
                .threshold(group.threshold.clone())
                .next_keys(group.next_digests)
                .next_threshold(group.next_threshold)
                .witnesses(spec.witnesses)
                .witness_threshold(spec.witness_threshold)
                .build(),
        }
        .map_err(MultisigError::Codec)?;
        self.open(Ceremony::new(event, group.keys, group.threshold, None))
    }

    /// Propose a rotation (`rot`, or `drt` under a delegator), keeping the witnesses.
    ///
    /// The order of the new participants stands. An interaction still collecting shares at the
    /// same sequence number is dropped along with them.
    ///
    /// # Errors
    /// Returns what [`Self::propose_inception`] does, and also
    /// [`MultisigError::InvalidParticipants`] if the log can no longer rotate or the new keys
    /// do not open enough of its commitments, and [`MultisigError::ConflictingCeremony`] if
    /// another rotation or a signed event holds the sequence number.
    pub fn propose_rotation(
        &mut self,
        spec: MultisigRotationSpec<'_>,
    ) -> Result<MultisigCoSignNotice, MultisigError> {
        let state = spec.prior_kel.state();
        let group = SigningGroup::new(
            spec.new_participants,
            spec.new_signing_threshold,
            spec.new_next_threshold,
        )?;
        let opening = PriorOpening::of(&state, &group.keys)?;
        let keys = group.keys.clone();
        let threshold = group.threshold.clone();
        let event = build_rotation(&state, group)?;
        self.open(Ceremony::new(event, keys, threshold, Some(opening)))
    }

    /// Propose an interaction (`ixn`) that anchors `seals`.
    ///
    /// # Errors
    /// Returns [`MultisigError::InvalidParticipants`] if the log admits no interaction,
    /// [`MultisigError::UnknownOrDuplicateCeremony`] if the event is already proposed or
    /// signed, [`MultisigError::ConflictingCeremony`] if another event holds the sequence
    /// number, and [`MultisigError::Codec`] if the event cannot be built.
    pub fn propose_interaction(
        &mut self,
        prior_kel: &VerifiedKel,
        seals: Vec<Seal<'static>>,
    ) -> Result<MultisigCoSignNotice, MultisigError> {
        let state = prior_kel.state();
        if state.next_keys().is_empty() || state.is_establishment_only() {
            return Err(MultisigError::InvalidParticipants);
        }
        let event = InteractionBuilder::new()
            .prefix(state.prefix().clone().into_static())
            .prior_event_said(state.latest_said().clone().into_static())
            .sn(next_sequence(&state)?)
            .anchors(seals)
            .build()
            .map_err(MultisigError::Codec)?;
        let keys = owned_keys(&state);
        self.open(Ceremony::new(event, keys, state.threshold().clone(), None))
    }

    /// Check one co-signer's share and add it to its ceremony.
    ///
    /// The checks come before the share takes its signer's place, so a forged or altered
    /// share cannot keep the genuine one out. A share that completes the quorum also ends
    /// the ceremony.
    ///
    /// # Errors
    /// Returns [`MultisigError`] if there is no such ceremony or the share is refused.
    /// Nothing changes then.
    pub fn ingest_share(
        &mut self,
        coordinate: &EventCoordinate,
        share: Siger<'static>,
    ) -> Result<MultisigProgress, MultisigError> {
        let slot = self
            .slots
            .get_mut(&SlotKey::of(coordinate))
            .filter(|slot| slot.coordinate == *coordinate)
            .ok_or(MultisigError::UnknownOrDuplicateCeremony)?;
        let CeremonyStage::Collecting(ceremony) = &mut slot.stage else {
            return Err(MultisigError::UnknownOrDuplicateCeremony);
        };
        ceremony.check_share(&share)?;
        let index = share.index();
        let signatures = ceremony.signatures_with(&share);
        match ceremony.quorum(&signatures) {
            ThresholdVerdict::Satisfied => {
                let assembled_frame = ceremony.assemble(&signatures)?;
                slot.stage = CeremonyStage::Completed;
                Ok(MultisigProgress::QuorumMet { assembled_frame })
            }
            ThresholdVerdict::Unsatisfied => {
                ceremony.shares.insert(index, share);
                Ok(MultisigProgress::AwaitingQuorum {
                    accepted_count: ceremony.shares.len(),
                })
            }
        }
    }

    fn open(&mut self, ceremony: Ceremony) -> Result<MultisigCoSignNotice, MultisigError> {
        let canonical_event_bytes = ceremony.event.serialized.as_bytes().to_vec();
        let event = KeriEvent::deserialize(&canonical_event_bytes, DEFAULT_CESR_FRAME_LIMITS.json)
            .map_err(MultisigError::Codec)?;
        let coordinate = EventCoordinate::from_event(&event);
        let kind = event.message_type();
        let key = SlotKey::of(&coordinate);
        if let Some(occupant) = self.slots.get(&key) {
            occupant.yield_to(&coordinate, kind)?;
        }
        self.slots.insert(
            key,
            Slot {
                coordinate: coordinate.clone(),
                kind,
                stage: CeremonyStage::Collecting(Box::new(ceremony)),
            },
        );
        Ok(MultisigCoSignNotice {
            coordinate,
            canonical_event_bytes,
            wake_class: WakeClass::UserActionRequired,
        })
    }
}

/// Keys and commitments of a group whose thresholds they can meet.
struct SigningGroup {
    keys: Vec<VerifyingKey<'static>>,
    threshold: SigningThreshold,
    next_digests: Vec<Digest<'static>>,
    next_threshold: SigningThreshold,
}

impl SigningGroup {
    fn new(
        participants: Vec<MultisigParticipant>,
        threshold: SigningThreshold,
        next_threshold: SigningThreshold,
    ) -> Result<Self, MultisigError> {
        let count = participants.len();
        let keys_rotate = participants
            .iter()
            .all(|member| member.verifying_key.as_matter().code().is_transferable());
        let commitments_are_strong = participants
            .iter()
            .all(|member| *member.next_key_digest.as_matter().code() == DigestCode::Blake3_512);
        let distinct_keys: BTreeSet<_> = participants
            .iter()
            .map(|member| member.verifying_key.to_qb64())
            .collect();
        let distinct_digests: BTreeSet<_> = participants
            .iter()
            .map(|member| member.next_key_digest.to_qb64())
            .collect();
        let thresholds_are_reachable = ThresholdBitmask::check_capacity(count).is_ok()
            && threshold.check_well_formed(count).is_ok()
            && next_threshold.check_well_formed(count).is_ok();
        if !(keys_rotate
            && commitments_are_strong
            && thresholds_are_reachable
            && distinct_keys.len() == count
            && distinct_digests.len() == count)
        {
            return Err(MultisigError::InvalidParticipants);
        }
        let (keys, next_digests) = participants
            .into_iter()
            .map(|member| (member.verifying_key, member.next_key_digest))
            .unzip();
        Ok(Self {
            keys,
            threshold,
            next_digests,
            next_threshold,
        })
    }
}

/// The commitments a rotation has to open, and which of them each new key opens.
#[derive(Clone, Debug)]
struct PriorOpening {
    next_digests: Vec<Digest<'static>>,
    next_threshold: SigningThreshold,
    /// For each new key, the position of the commitment it opens, or `None` for a new member.
    positions: Vec<Option<u32>>,
}

impl PriorOpening {
    fn of(state: &KeyState<'_>, keys: &[VerifyingKey<'_>]) -> Result<Self, MultisigError> {
        let positions: Vec<Option<u32>> = keys
            .iter()
            .map(|key| {
                let opened = key.to_qb64b();
                state
                    .next_keys()
                    .iter()
                    .position(|digest| digest.verify(&opened))
                    .and_then(|position| u32::try_from(position).ok())
            })
            .collect();
        let reachable = ThresholdBitmask::from_indices(positions.iter().copied().flatten())
            .is_ok_and(|exposed| {
                state.next_threshold().judge(exposed) == ThresholdVerdict::Satisfied
            });
        if state.next_keys().is_empty() || !reachable {
            return Err(MultisigError::InvalidParticipants);
        }
        Ok(Self {
            next_digests: state
                .next_keys()
                .iter()
                .cloned()
                .map(Digest::into_static)
                .collect(),
            next_threshold: state.next_threshold().clone(),
            positions,
        })
    }

    /// Refuse a share that names another commitment than its key opens, or leaves it out.
    fn check_share(&self, share: &Siger<'_>) -> Result<(), MultisigError> {
        let expected = usize::try_from(share.index())
            .ok()
            .and_then(|slot| self.positions.get(slot));
        if expected == Some(&share.ondex()) {
            Ok(())
        } else {
            Err(MultisigError::PriorNextIndexMismatch)
        }
    }
}

/// A proposed event, shared between clones of a coordinator.
#[derive(Clone)]
struct ProposedEvent {
    serialized: Arc<SerializedEvent>,
}

impl fmt::Debug for ProposedEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProposedEvent")
            .field("said", self.serialized.said())
            .finish_non_exhaustive()
    }
}

/// One event and the shares collected for it.
#[derive(Clone, Debug)]
struct Ceremony {
    event: ProposedEvent,
    keys: Vec<VerifyingKey<'static>>,
    threshold: SigningThreshold,
    /// Present for a rotation.
    opening: Option<PriorOpening>,
    shares: BTreeMap<u32, Siger<'static>>,
}

impl Ceremony {
    fn new(
        event: SerializedEvent,
        keys: Vec<VerifyingKey<'static>>,
        threshold: SigningThreshold,
        opening: Option<PriorOpening>,
    ) -> Self {
        Self {
            event: ProposedEvent {
                serialized: Arc::new(event),
            },
            keys,
            threshold,
            opening,
            shares: BTreeMap::new(),
        }
    }

    const fn authority(&self) -> Authority<'_> {
        Authority::new(self.keys.as_slice(), &self.threshold)
    }

    fn check_share(&self, share: &Siger<'static>) -> Result<(), MultisigError> {
        let index = share.index();
        if usize::try_from(index).map_or(true, |slot| slot >= self.keys.len()) {
            return Err(MultisigError::IndexOutOfBounds { index });
        }
        if self.shares.contains_key(&index) {
            return Err(MultisigError::DuplicateShare { index });
        }
        if let Some(opening) = &self.opening {
            opening.check_share(share)?;
        }
        let verified = self
            .authority()
            .verify_partial(
                self.event.serialized.as_bytes(),
                core::slice::from_ref(share),
            )
            .is_ok_and(|partial| partial.verified_indices().contains(index));
        if verified {
            Ok(())
        } else {
            Err(MultisigError::InvalidSignatureShare)
        }
    }

    /// The accepted signatures and `share`, in signer order.
    fn signatures_with(&self, share: &Siger<'static>) -> Vec<Siger<'static>> {
        let mut shares = self.shares.clone();
        shares.insert(share.index(), share.clone());
        shares.into_values().collect()
    }

    /// Judge the signing threshold and, for a rotation, the threshold it was committed to.
    fn quorum(&self, signatures: &[Siger<'static>]) -> ThresholdVerdict {
        let authority = self.authority();
        let body = self.event.serialized.as_bytes();
        let judged = match &self.opening {
            Some(opening) => Commitment::new(&opening.next_digests, &opening.next_threshold)
                .verify_opening(&authority, body, signatures),
            None => authority.verify(body, signatures).map(|_verified| ()),
        };
        match judged {
            Ok(()) => ThresholdVerdict::Satisfied,
            Err(_unmet) => ThresholdVerdict::Unsatisfied,
        }
    }

    fn assemble(&self, signatures: &[Siger<'static>]) -> Result<CesrFrame, MultisigError> {
        let group = ControllerIdxSigs::from_indexed_signatures(signatures).map_err(|source| {
            MultisigError::Frame(FrameValidationError::SignatureGroup { source })
        })?;
        let raw = self
            .event
            .serialized
            .frame_v1(&group, None)
            .map_err(|source| MultisigError::Frame(FrameValidationError::Framing { source }))?;
        CesrFrame::new(Bytes::from(raw)).map_err(MultisigError::Frame)
    }
}

fn build_rotation(
    state: &KeyState<'_>,
    group: SigningGroup,
) -> Result<SerializedEvent, MultisigError> {
    let prefix = state.prefix().clone().into_static();
    let prior_said = state.latest_said().clone().into_static();
    let witnesses: Vec<BasicPrefix<'static>> = state
        .witnesses()
        .iter()
        .cloned()
        .map(BasicPrefix::into_static)
        .collect();
    let witness_threshold = state.witness_threshold().value();
    let sn = next_sequence(state)?;
    if state.delegator().is_some() {
        DelegatedRotationBuilder::new()
            .prefix(prefix)
            .prior_event_said(prior_said)
            .keys(group.keys)
            .prior_witnesses(witnesses)
            .sn(sn)
            .threshold(group.threshold)
            .next_keys(group.next_digests)
            .next_threshold(group.next_threshold)
            .witness_threshold(witness_threshold)
            .build()
    } else {
        RotationBuilder::new()
            .prefix(prefix)
            .prior_event_said(prior_said)
            .keys(group.keys)
            .prior_witnesses(witnesses)
            .sn(sn)
            .threshold(group.threshold)
            .next_keys(group.next_digests)
            .next_threshold(group.next_threshold)
            .witness_threshold(witness_threshold)
            .build()
    }
    .map_err(MultisigError::Codec)
}

fn owned_keys(state: &KeyState<'_>) -> Vec<VerifyingKey<'static>> {
    state
        .keys()
        .iter()
        .cloned()
        .map(VerifyingKey::into_static)
        .collect()
}

/// Sequence number after the head of the log, which a log at its last number has none of.
fn next_sequence(state: &KeyState<'_>) -> Result<u128, MultisigError> {
    SequenceNo::new(state.sn().value())
        .next()
        .map(SequenceNo::value)
        .map_err(|_exhausted| MultisigError::InvalidParticipants)
}
