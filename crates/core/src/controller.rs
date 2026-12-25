//! Pure sans-IO KERI controller lifecycle: `incept`, `delegate_incept`, `interact`,
//! and crash-safe 2-phase `prepare_rotation` / `finalize_rotation` / `abandon_rotation`.

mod rehydrate;
mod rotate;

use alloc::vec;
use alloc::vec::Vec;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Number;
use core::convert::Infallible;
use keri_codec::{DelegatedInceptionBuilder, InceptionBuilder, InteractionBuilder};
use keri_events::{
    BasicPrefix, ConfigTrait, Digest, KeriEvent, Seal, SigningThreshold, ThresholdVerdict,
    VerifyingKey,
};
use selo_verify::VerifiedKel;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::CesrFrame;
use crate::custody::{RotationCustody, Signer};
use crate::error::{ControllerError, FrameValidationError, RotationTransitionError};
use crate::event_framing::{parse_single_event_message, sign_and_frame_event};
use crate::identifiers::{
    ControllerAid, DeviceNodeAid, EventSaid, SequenceNo, SequenceOverflowError,
};
use crate::key_algorithm::KeyAlgorithm;
use crate::rotation::{
    LastPromotedRotation, PendingRotation, RotationCommandId, RotationLedger, RotationPhase,
};
use crate::sole_signer::sole_signer_verdict;

use rehydrate::{rehydrate_idle, rehydrate_prepared, validate_last_promoted_in_kel};
pub use rotate::{
    abandon_orphaned_rotation, abandon_rotation, finalize_rotation, prepare_rotation,
};

/// Configuration for incepting a transferable Root (`icp`) or Delegated (`dip`) AID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InceptionConfig {
    next_key_digests: Vec<Digest<'static>>,
    next_threshold: Option<SigningThreshold>,
    witnesses: Vec<BasicPrefix<'static>>,
    witness_threshold: Option<u32>,
    config_traits: Vec<ConfigTrait>,
    anchors: Vec<Seal<'static>>,
}

impl InceptionConfig {
    /// Configure a single-key transferable inception committing one `BLAKE3-512` next-key digest.
    #[must_use]
    pub fn single_key(next_key_digest: Digest<'static>) -> Self {
        Self {
            next_key_digests: vec![next_key_digest],
            next_threshold: Some(SigningThreshold::Simple(1)),
            witnesses: Vec::new(),
            witness_threshold: None,
            config_traits: Vec::new(),
            anchors: Vec::new(),
        }
    }

    /// Configure a single-key transferable inception from `custody`'s pre-rotated next-key digest.
    ///
    /// # Errors
    /// Returns `C::Error` if the custody backend cannot supply its next-key commitment.
    pub fn from_custody<C: RotationCustody>(custody: &C) -> Result<Self, C::Error> {
        Ok(Self::single_key(custody.next_key_commitment()?))
    }

    /// Append reserve pre-rotation digests (e.g., an offline Recovery Kit commitment)
    /// alongside the primary next-key digest, with optional next signing threshold.
    #[must_use]
    pub fn with_reserve_next_keys(
        mut self,
        reserve_digests: Vec<Digest<'static>>,
        next_threshold: Option<SigningThreshold>,
    ) -> Self {
        self.next_key_digests.extend(reserve_digests);
        if next_threshold.is_some() {
            self.next_threshold = next_threshold;
        }
        self
    }

    /// Configure initial witness basic prefixes and optional `toad` threshold.
    #[must_use]
    pub fn with_witnesses(
        mut self,
        witnesses: Vec<BasicPrefix<'static>>,
        witness_threshold: Option<u32>,
    ) -> Self {
        self.witnesses = witnesses;
        self.witness_threshold = witness_threshold;
        self
    }

    /// Configure identifier configuration traits (e.g., `EstablishmentOnly`, `DoNotDelegate`).
    #[must_use]
    pub fn with_config_traits(mut self, traits: Vec<ConfigTrait>) -> Self {
        self.config_traits = traits;
        self
    }

    /// Attach initial anchor seals (`a`) to the inception event.
    #[must_use]
    pub fn with_anchors(mut self, anchors: Vec<Seal<'static>>) -> Self {
        self.anchors = anchors;
        self
    }
}

/// Policy controlling how prior unexposed pre-rotation reserve commitments (e.g., an
/// offline Recovery Kit digest) are handled during a rotation (`M4`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReservePolicy {
    /// Preserve every unexposed pre-rotation commitment digest from the current KEL's `n`
    /// (excluding the commitment opened by this rotation) alongside custody's newly derived
    /// `g + 2` key.
    CarryUnexposed,
    /// Replace prior reserve commitments with an explicit list of `BLAKE3-512` digests.
    Replace(Vec<Digest<'static>>),
    /// Explicitly drop all prior reserve commitments (single custody next-key only).
    Drop,
}

/// Strategy describing how the rotation's pre-rotated `n` commitments are assembled.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NextKeyStrategy {
    /// Custody derives/generates the primary `g + 2` key under `algorithm`, combining it with
    /// reserve digests governed by `reserve_policy` so custody and KEL stay synchronized.
    CustodyDerived {
        /// Algorithm for the newly pre-rotated `g + 2` key.
        algorithm: KeyAlgorithm,
        /// Explicit policy for prior or replacement reserve pre-rotation digests.
        reserve_policy: ReservePolicy,
        /// Optional explicit `nt` threshold (defaults to `SigningThreshold::Simple(1)`).
        next_threshold: Option<SigningThreshold>,
    },
}

/// Options governing one 2-phase rotation (`rot` for Root AIDs, `drt` for Delegated AIDs).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RotationPlan {
    command_id: RotationCommandId,
    next_key_strategy: NextKeyStrategy,
    witness_removals: Vec<BasicPrefix<'static>>,
    witness_additions: Vec<BasicPrefix<'static>>,
    witness_threshold: Option<u32>,
    anchors: Vec<Seal<'static>>,
}

impl RotationPlan {
    /// Plan a rotation under `command_id` deriving the next-next key using `next_key_algorithm`,
    /// preserving any unexposed reserve commitments (`ReservePolicy::CarryUnexposed`) by default
    /// so offline Recovery Kit keys are never silently dropped.
    #[must_use]
    pub fn new(command_id: RotationCommandId, next_key_algorithm: KeyAlgorithm) -> Self {
        Self {
            command_id,
            next_key_strategy: NextKeyStrategy::CustodyDerived {
                algorithm: next_key_algorithm,
                reserve_policy: ReservePolicy::CarryUnexposed,
                next_threshold: Some(SigningThreshold::Simple(1)),
            },
            witness_removals: Vec::new(),
            witness_additions: Vec::new(),
            witness_threshold: None,
            anchors: Vec::new(),
        }
    }

    /// Explicitly select how reserve pre-rotation commitments are handled during this rotation.
    #[must_use]
    pub fn with_reserve_policy(
        mut self,
        reserve_policy: ReservePolicy,
        next_threshold: Option<SigningThreshold>,
    ) -> Self {
        let NextKeyStrategy::CustodyDerived {
            reserve_policy: ref mut existing,
            next_threshold: ref mut existing_threshold,
            ..
        } = self.next_key_strategy;
        *existing = reserve_policy;
        if next_threshold.is_some() {
            *existing_threshold = next_threshold;
        }
        self
    }

    /// Replace reserve pre-rotation commitments with explicit `BLAKE3-512` digests alongside
    /// custody's derived `g + 2` digest.
    #[must_use]
    pub fn with_reserve_next_keys(
        mut self,
        reserve_digests: Vec<Digest<'static>>,
        next_threshold: Option<SigningThreshold>,
    ) -> Self {
        let NextKeyStrategy::CustodyDerived {
            reserve_policy: ref mut existing,
            next_threshold: ref mut existing_threshold,
            ..
        } = self.next_key_strategy;
        match existing {
            ReservePolicy::Replace(digests) => digests.extend(reserve_digests),
            ReservePolicy::CarryUnexposed | ReservePolicy::Drop => {
                *existing = ReservePolicy::Replace(reserve_digests);
            }
        }
        if next_threshold.is_some() {
            *existing_threshold = next_threshold;
        }
        self
    }

    /// Specify witness cuts (`br`), witness additions (`ba`), and optional post-rotation `bt`.
    #[must_use]
    pub fn with_witness_changes(
        mut self,
        removals: Vec<BasicPrefix<'static>>,
        additions: Vec<BasicPrefix<'static>>,
        witness_threshold: Option<u32>,
    ) -> Self {
        self.witness_removals = removals;
        self.witness_additions = additions;
        self.witness_threshold = witness_threshold;
        self
    }

    /// Attach anchor seals (`a`), such as a delegator anchoring a child `dip`/`drt` during a `rot`.
    #[must_use]
    pub fn with_anchors(mut self, anchors: Vec<Seal<'static>>) -> Self {
        self.anchors = anchors;
        self
    }

    /// Stable rotation command identifier.
    #[must_use]
    pub const fn command_id(&self) -> RotationCommandId {
        self.command_id
    }
}

/// Uncommitted signed interaction event (`ixn`) latched on [`ControllerLedger`] to
/// prevent signing two conflicting interactions at the same sequence number (`M3`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingInteraction {
    aid: ControllerAid,
    prior_said: EventSaid,
    interaction_said: EventSaid,
    sn: SequenceNo,
    anchors: Vec<Seal<'static>>,
    interaction_frame: CesrFrame,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingInteractionWire {
    interaction_frame: CesrFrame,
}

impl PendingInteraction {
    /// Parse and validate a [`PendingInteraction`] from a canonical signed `ixn` [`CesrFrame`].
    ///
    /// # Errors
    /// Returns [`FrameValidationError`] if the frame is not a well-formed interaction event
    /// for a transferable identifier.
    pub fn from_frame(interaction_frame: CesrFrame) -> Result<Self, FrameValidationError> {
        let message = parse_single_event_message(interaction_frame.as_bytes())?;
        let KeriEvent::Interaction(ixn) = message.event() else {
            return Err(FrameValidationError::WrongEventKind);
        };
        let Ok(aid) = ControllerAid::new(ixn.prefix().clone().into_static()) else {
            return Err(FrameValidationError::NonTransferableRotation);
        };
        let prior_said = EventSaid::new(ixn.prior_event_said().clone().into_static());
        let interaction_said = EventSaid::new(ixn.said().clone().into_static());
        let sn = SequenceNo::from(ixn.sn());
        let anchors: Vec<Seal<'static>> = ixn
            .anchors()
            .iter()
            .map(|seal| seal.clone().into_static())
            .collect();
        Ok(Self {
            aid,
            prior_said,
            interaction_said,
            sn,
            anchors,
            interaction_frame,
        })
    }

    /// Identifier (`i`) whose log this interaction extends.
    #[must_use]
    pub const fn aid(&self) -> &ControllerAid {
        &self.aid
    }

    /// Predecessor event SAID (`p`) bound by this interaction.
    #[must_use]
    pub const fn prior_said(&self) -> &EventSaid {
        &self.prior_said
    }

    /// Canonical interaction event SAID (`d`).
    #[must_use]
    pub const fn interaction_said(&self) -> &EventSaid {
        &self.interaction_said
    }

    /// Sequence number (`s`) occupied by this pending interaction.
    #[must_use]
    pub const fn sn(&self) -> SequenceNo {
        self.sn
    }

    /// Anchor seals (`a`) carried in this pending interaction.
    #[must_use]
    pub fn anchors(&self) -> &[Seal<'static>] {
        &self.anchors
    }

    /// Canonical signed `ixn` CESR wire frame (safe to re-send on retry).
    #[must_use]
    pub const fn interaction_frame(&self) -> &CesrFrame {
        &self.interaction_frame
    }

    fn to_anchored(&self) -> AnchoredInteraction {
        AnchoredInteraction {
            aid: self.aid.clone(),
            interaction_said: self.interaction_said.clone(),
            sn: self.sn,
            interaction_frame: self.interaction_frame.clone(),
        }
    }
}

impl Serialize for PendingInteraction {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = PendingInteractionWire {
            interaction_frame: self.interaction_frame.clone(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PendingInteraction {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = PendingInteractionWire::deserialize(deserializer)?;
        Self::from_frame(wire.interaction_frame).map_err(de::Error::custom)
    }
}

/// Sans-IO local controller state tracking an identifier's committed head and 2-phase rotation status.
///
/// Reconstructible across process restarts from durable `&VerifiedKel` and persisted
/// `Option<PendingRotation>` via [`ControllerLedger::rehydrate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControllerLedger {
    aid: ControllerAid,
    delegator: Option<ControllerAid>,
    latest_said: EventSaid,
    last_est_said: EventSaid,
    rotation_ledger: RotationLedger,
    pending_rotation: Option<PendingRotation>,
    pending_interaction: Option<PendingInteraction>,
    last_promoted: Option<LastPromotedRotation>,
}

impl ControllerLedger {
    fn from_genesis(
        aid: ControllerAid,
        delegator: Option<ControllerAid>,
        inception_said: EventSaid,
    ) -> Self {
        Self {
            aid,
            delegator,
            latest_said: inception_said.clone(),
            last_est_said: inception_said,
            rotation_ledger: RotationLedger::at_inception(),
            pending_rotation: None,
            pending_interaction: None,
            last_promoted: None,
        }
    }

    /// Rehydrate a [`ControllerLedger`] across a restart from a verified KEL plus optional
    /// durable `pending_rotation` and SAID-bound `last_promoted` records.
    ///
    /// Supports both pre-KEL-commit crashes (where `verified_kel` is still at `pending.next_sn() - 1`)
    /// and post-KEL-commit crashes (where `verified_kel` already committed `pending` at
    /// `pending.next_sn()`), counting rotations strictly before `pending.next_sn()` so
    /// [`finalize_rotation`] advances `active_generation` cleanly from `g -> g + 1`.
    ///
    /// # Errors
    /// Returns [`ControllerError`] if the KEL or the delegator it names is non-transferable,
    /// or any rehydration record disagrees with `verified_kel`.
    pub fn rehydrate(
        verified_kel: &VerifiedKel,
        pending_rotation: Option<PendingRotation>,
        last_promoted: Option<LastPromotedRotation>,
    ) -> Result<Self, ControllerError<Infallible>> {
        Self::rehydrate_with_pending_interaction(
            verified_kel,
            pending_rotation,
            None,
            last_promoted,
        )
    }

    /// Rehydrate a [`ControllerLedger`] across a restart from a verified KEL plus optional
    /// durable `pending_rotation`, `pending_interaction` (`M2`), and SAID-bound
    /// `last_promoted` records.
    ///
    /// If `pending_interaction` already committed at its sequence number with matching SAID,
    /// the latch is cleared cleanly; if `verified_kel` still sits at `sn - 1` with matching
    /// `prior_said`, the latch is preserved so post-restart retries cannot self-equivocate.
    ///
    /// # Errors
    /// Returns [`ControllerError`] if any rehydration record conflicts with `verified_kel`
    /// or with a concurrent `pending_rotation`.
    pub fn rehydrate_with_pending_interaction(
        verified_kel: &VerifiedKel,
        pending_rotation: Option<PendingRotation>,
        pending_interaction: Option<PendingInteraction>,
        last_promoted: Option<LastPromotedRotation>,
    ) -> Result<Self, ControllerError<Infallible>> {
        let state = verified_kel.state();
        if !state.is_transferable() {
            return Err(ControllerError::NonTransferableIdentifier);
        }
        let Ok(aid) = ControllerAid::new(state.prefix().clone().into_static()) else {
            return Err(ControllerError::NonTransferableIdentifier);
        };
        let Ok(delegator) = state
            .delegator()
            .map(|delegator| ControllerAid::new(delegator.clone().into_static()))
            .transpose()
        else {
            return Err(ControllerError::NonTransferableDelegator);
        };
        validate_last_promoted_in_kel(verified_kel, last_promoted.as_ref())?;

        match (pending_rotation, pending_interaction) {
            (Some(_), Some(_)) => Err(ControllerError::InvalidRehydrationState),
            (None, pending_ixn) => {
                rehydrate_idle(verified_kel, aid, delegator, pending_ixn, last_promoted)
            }
            (Some(pending), None) => {
                rehydrate_prepared(verified_kel, aid, delegator, pending, last_promoted)
            }
        }
    }

    /// Advance an `Idle` [`ControllerLedger`] to observe newly committed non-establishment
    /// interaction events (`ixn`) present in `verified_kel`.
    ///
    /// Refuses to advance while a rotation is `Prepared` or if `verified_kel` contains an
    /// unobserved establishment rotation.
    ///
    /// # Errors
    /// Returns [`ControllerError`] on pending rotation conflict, AID/delegator mismatch,
    /// stale KEL, or establishment divergence.
    pub fn observe_kel(
        &mut self,
        verified_kel: &VerifiedKel,
    ) -> Result<(), ControllerError<Infallible>> {
        if self.pending_rotation.is_some() {
            return Err(ControllerError::Transition {
                source: RotationTransitionError::PendingRotationConflict,
            });
        }
        validate_kel_identity(self, verified_kel)?;
        let state = verified_kel.state();
        if state.last_establishment().said != self.last_est_said.as_said() {
            return Err(ControllerError::KelHeadMismatch);
        }
        let current_sn = self.committed_sn();
        let observed_sn = SequenceNo::new(state.sn().value());
        if observed_sn < current_sn {
            return Err(ControllerError::StaleKelHead {
                expected_sn: current_sn,
                actual_sn: observed_sn,
            });
        }
        let Some(anchor_event) = verified_kel.event_at(current_sn.value()) else {
            return Err(ControllerError::KelHeadMismatch);
        };
        if anchor_event.coordinate().said() != self.latest_said.as_said() {
            return Err(ControllerError::KelHeadMismatch);
        }
        let mut step_sn = current_sn;
        while step_sn < observed_sn {
            step_sn = next_sequence(step_sn)?;
            let Some(ev) = verified_kel.event_at(step_sn.value()) else {
                return Err(ControllerError::KelHeadMismatch);
            };
            if !matches!(ev.event(), KeriEvent::Interaction(_)) {
                return Err(ControllerError::KelHeadMismatch);
            }
            self.rotation_ledger
                .record_verified_interaction(step_sn)
                .map_err(|source| ControllerError::Transition { source })?;
        }
        self.latest_said = EventSaid::new(state.latest_said().clone().into_static());
        if self
            .pending_interaction
            .as_ref()
            .is_some_and(|pending| observed_sn >= pending.sn)
        {
            self.pending_interaction = None;
        }
        Ok(())
    }

    /// Identifier (`i`) whose key event log this ledger drives.
    ///
    /// The ledger of a delegated device names the device here, as the controller of its
    /// own log; [`DelegatedInception::aid`] names the same identifier as a
    /// [`DeviceNodeAid`].
    #[must_use]
    pub const fn aid(&self) -> &ControllerAid {
        &self.aid
    }

    /// Delegator (`di`) if this ledger drives a delegated identifier.
    #[must_use]
    pub const fn delegator(&self) -> Option<&ControllerAid> {
        self.delegator.as_ref()
    }

    /// Latest committed KEL event SAID known to this controller.
    #[must_use]
    pub const fn latest_said(&self) -> &EventSaid {
        &self.latest_said
    }

    /// Latest committed KEL sequence number known to this controller.
    ///
    /// ```compile_fail,E0308
    /// use selo_core::ControllerLedger;
    /// fn misuse(ledger: &ControllerLedger) -> u128 {
    ///     ledger.committed_sn()
    /// }
    /// ```
    #[must_use]
    pub const fn committed_sn(&self) -> SequenceNo {
        self.rotation_ledger.committed_sn()
    }

    /// Active device key generation (`0` at inception).
    #[must_use]
    pub const fn active_generation(&self) -> u64 {
        self.rotation_ledger.active_generation()
    }

    /// Current 2-phase rotation phase.
    #[must_use]
    pub const fn rotation_phase(&self) -> RotationPhase {
        self.rotation_ledger.phase()
    }

    /// Currently prepared uncommitted rotation ticket, if any.
    #[must_use]
    pub const fn pending_rotation(&self) -> Option<&PendingRotation> {
        self.pending_rotation.as_ref()
    }

    /// Currently pending uncommitted interaction event, if any.
    #[must_use]
    pub const fn pending_interaction(&self) -> Option<&PendingInteraction> {
        self.pending_interaction.as_ref()
    }

    /// Durable SAID-bound idempotency record of the last promoted rotation, if any.
    #[must_use]
    pub const fn last_promoted(&self) -> Option<&LastPromotedRotation> {
        self.last_promoted.as_ref()
    }
}

/// Output of [`incept`] for a newly created transferable Root AID (`icp`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InceptedIdentity {
    /// Self-addressing identifier prefix (`i`).
    pub aid: ControllerAid,
    /// Canonical inception event SAID (`d`).
    pub inception_said: EventSaid,
    /// Canonical signed `icp` CESR wire frame.
    pub inception_frame: CesrFrame,
    /// Initialized controller ledger at `sn = 0`, `active_generation = 0`.
    pub controller: ControllerLedger,
}

/// Output of [`delegate_incept`] for a newly created Delegated Sub-AID (`dip`).
///
/// The device and the controller that delegates to it are different roles:
///
/// ```compile_fail,E0308
/// use selo_core::{DelegatedInception, DeviceNodeAid};
/// fn requires_device(_: &DeviceNodeAid) {}
/// fn misuse(delegated: &DelegatedInception) {
///     requires_device(&delegated.delegator);
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegatedInception {
    /// Self-addressing delegated identifier prefix (`i`).
    pub aid: DeviceNodeAid,
    /// Governing delegator identifier prefix (`di`).
    pub delegator: ControllerAid,
    /// Canonical delegated inception event SAID (`d`).
    pub inception_said: EventSaid,
    /// Canonical signed `dip` CESR wire frame.
    pub inception_frame: CesrFrame,
    /// Event seal (`Seal::Event { i, s: 0, d }`) that the delegator anchors in its KEL.
    pub anchor_seal: Seal<'static>,
    /// Initialized delegated controller ledger at `sn = 0`, `active_generation = 0`.
    pub controller: ControllerLedger,
}

/// Output of [`interact`] for an uncommitted signed interaction event (`ixn`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnchoredInteraction {
    /// Identifier (`i`) whose key event log the interaction extends.
    pub aid: ControllerAid,
    /// Canonical interaction event SAID (`d`).
    pub interaction_said: EventSaid,
    /// Sequence number (`s`) of this interaction event.
    pub sn: SequenceNo,
    /// Canonical signed `ixn` CESR wire frame.
    pub interaction_frame: CesrFrame,
}

/// Incept a new transferable Root AID (`icp`) enforcing Day-1 `BLAKE3-512` pre-rotation
/// commitments and transferable signing keys (HLD §4.2).
///
/// # Errors
/// Returns [`ControllerError`] if the signing key is non-transferable, `next_key_digests`
/// is empty or weaker than `BLAKE3-512`, or signing/framing fails.
pub fn incept<S: Signer>(
    signer: &S,
    config: &InceptionConfig,
) -> Result<InceptedIdentity, ControllerError<S::Error>> {
    let current_vk = read_transferable_verifying_key(signer)?;
    validate_blake3_512_digests(&config.next_key_digests)?;

    let mut builder = InceptionBuilder::new()
        .keys(vec![current_vk])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(config.next_key_digests.clone())
        .next_threshold(
            config
                .next_threshold
                .clone()
                .unwrap_or(SigningThreshold::Simple(1)),
        )
        .witnesses(config.witnesses.clone())
        .config(config.config_traits.clone())
        .anchors(config.anchors.clone());
    if let Some(toad) = config.witness_threshold {
        builder = builder.witness_threshold(toad);
    }
    let serialized = builder
        .build()
        .map_err(|source| ControllerError::Codec { source })?;
    let frame = sign_and_frame_event(&serialized, signer, 0, Some(0))?;
    let inception_said = EventSaid::new(serialized.said().clone());
    let aid = ControllerAid::incepted_by(&inception_said);
    let controller = ControllerLedger::from_genesis(aid.clone(), None, inception_said.clone());
    Ok(InceptedIdentity {
        aid,
        inception_said,
        inception_frame: frame,
        controller,
    })
}

/// Incept a new transferable Delegated Sub-AID (`dip`) anchored by `delegator` (HLD §4.1).
///
/// Returns the signed `dip` frame together with the exact [`Seal::Event`] that `delegator`
/// must commit in its KEL (via [`interact`] or [`prepare_rotation`] `anchors`).
///
/// # Errors
/// Returns [`ControllerError`] if the signing key is non-transferable, `next_key_digests`
/// is empty or weaker than `BLAKE3-512`, or signing/framing fails.
pub fn delegate_incept<S: Signer>(
    delegator: ControllerAid,
    signer: &S,
    config: &InceptionConfig,
) -> Result<DelegatedInception, ControllerError<S::Error>> {
    let current_vk = read_transferable_verifying_key(signer)?;
    validate_blake3_512_digests(&config.next_key_digests)?;

    let mut builder = DelegatedInceptionBuilder::new(delegator.as_identifier().clone())
        .keys(vec![current_vk])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(config.next_key_digests.clone())
        .next_threshold(
            config
                .next_threshold
                .clone()
                .unwrap_or(SigningThreshold::Simple(1)),
        )
        .witnesses(config.witnesses.clone())
        .config(config.config_traits.clone())
        .anchors(config.anchors.clone());
    if let Some(toad) = config.witness_threshold {
        builder = builder.witness_threshold(toad);
    }
    let serialized = builder
        .build()
        .map_err(|source| ControllerError::Codec { source })?;
    let frame = sign_and_frame_event(&serialized, signer, 0, Some(0))?;
    let inception_said = EventSaid::new(serialized.said().clone());
    let aid = DeviceNodeAid::incepted_by(&inception_said);
    let anchor_seal = Seal::Event {
        i: aid.as_identifier().clone(),
        s: Number::from(SequenceNo::ZERO),
        d: inception_said.as_said().clone(),
    };
    let controller = ControllerLedger::from_genesis(
        ControllerAid::incepted_by(&inception_said),
        Some(delegator.clone()),
        inception_said.clone(),
    );
    Ok(DelegatedInception {
        aid,
        delegator,
        inception_said,
        inception_frame: frame,
        anchor_seal,
        controller,
    })
}

/// Construct and sign an interaction event (`ixn`) anchoring `anchors` (e.g., delegation seals)
/// and latch it as [`PendingInteraction`] on `controller` so retrying with the exact same
/// `(sn, prior_said, anchors)` replays idempotently while conflicting anchors at the same
/// sequence number fail closed without self-equivocation (`M3`).
///
/// Call [`ControllerLedger::observe_kel`] after the interaction commits in the verified KEL.
///
/// # Errors
/// Returns [`ControllerError`] if a rotation is currently `Prepared`, a conflicting interaction
/// is already pending at this sequence number, the identifier is `EstablishmentOnly` or
/// non-transferable, `verified_kel` disagrees with `controller`, `signer`'s current key is not
/// active in `verified_kel`, or signing/framing fails.
pub fn interact<S: Signer>(
    controller: &mut ControllerLedger,
    signer: &S,
    verified_kel: &VerifiedKel,
    anchors: Vec<Seal<'static>>,
) -> Result<AnchoredInteraction, ControllerError<S::Error>> {
    if controller.pending_rotation.is_some() {
        return Err(ControllerError::Transition {
            source: RotationTransitionError::PendingRotationConflict,
        });
    }
    validate_kel_matches_controller(controller, verified_kel)?;
    let state = verified_kel.state();
    if state.is_establishment_only() {
        return Err(ControllerError::EstablishmentOnly);
    }
    let next_sn = next_sequence(SequenceNo::new(state.sn().value()))?;
    let prior_said = EventSaid::new(state.latest_said().clone().into_static());
    if let Some(pending) = &controller.pending_interaction {
        if pending.sn == next_sn && pending.prior_said == prior_said && pending.anchors == anchors {
            return Ok(pending.to_anchored());
        }
        return Err(ControllerError::ConflictingPendingInteraction);
    }
    let signer_vk = signer
        .current_verifying_key()
        .map_err(|source| ControllerError::Custody { source })?;
    let key_index = locate_active_key_index(state.keys(), &signer_vk)?;
    if sole_signer_reach(state.threshold(), key_index)? == ThresholdVerdict::Unsatisfied {
        return Err(ControllerError::SigningThresholdUnsatisfied);
    }
    let serialized = InteractionBuilder::new()
        .prefix(controller.aid.as_identifier().clone())
        .prior_event_said(prior_said.as_said().clone())
        .sn(next_sn.value())
        .anchors(anchors.clone())
        .build()
        .map_err(|source| ControllerError::Codec { source })?;
    let frame = sign_and_frame_event(&serialized, signer, key_index, Some(key_index))?;
    let interaction_said = EventSaid::new(serialized.said().clone());
    let pending = PendingInteraction {
        aid: controller.aid.clone(),
        prior_said,
        interaction_said,
        sn: next_sn,
        anchors,
        interaction_frame: frame,
    };
    let anchored = pending.to_anchored();
    controller.pending_interaction = Some(pending);
    Ok(anchored)
}

fn next_sequence<E: core::error::Error>(sn: SequenceNo) -> Result<SequenceNo, ControllerError<E>> {
    sn.next()
        .map_err(|SequenceOverflowError| ControllerError::Transition {
            source: RotationTransitionError::SequenceOverflow,
        })
}

fn lift_infallible_error<E: core::error::Error>(
    err: ControllerError<Infallible>,
) -> ControllerError<E> {
    match err {
        ControllerError::Custody { source } => match source {},
        ControllerError::Frame { source } => ControllerError::Frame { source },
        ControllerError::Transition { source } => ControllerError::Transition { source },
        ControllerError::Codec { source } => ControllerError::Codec { source },
        ControllerError::WireFraming { source } => ControllerError::WireFraming { source },
        ControllerError::SignatureGroup { source } => ControllerError::SignatureGroup { source },
        ControllerError::Digest { source } => ControllerError::Digest { source },
        ControllerError::NonTransferableKey => ControllerError::NonTransferableKey,
        ControllerError::NonTransferableDelegator => ControllerError::NonTransferableDelegator,
        ControllerError::NonTransferableIdentifier => ControllerError::NonTransferableIdentifier,
        ControllerError::EstablishmentOnly => ControllerError::EstablishmentOnly,
        ControllerError::MissingPreRotationCommitments => {
            ControllerError::MissingPreRotationCommitments
        }
        ControllerError::WeakPreRotationDigest => ControllerError::WeakPreRotationDigest,
        ControllerError::AidMismatch => ControllerError::AidMismatch,
        ControllerError::DelegatorMismatch => ControllerError::DelegatorMismatch,
        ControllerError::StaleKelHead {
            expected_sn,
            actual_sn,
        } => ControllerError::StaleKelHead {
            expected_sn,
            actual_sn,
        },
        ControllerError::KelHeadMismatch => ControllerError::KelHeadMismatch,
        ControllerError::SignerKeyNotActive => ControllerError::SignerKeyNotActive,
        ControllerError::SigningThresholdUnsatisfied => {
            ControllerError::SigningThresholdUnsatisfied
        }
        ControllerError::PreRotationCommitmentMismatch => {
            ControllerError::PreRotationCommitmentMismatch
        }
        ControllerError::PreRotationThresholdUnsatisfied => {
            ControllerError::PreRotationThresholdUnsatisfied
        }
        ControllerError::ConflictingRotationPlan => ControllerError::ConflictingRotationPlan,
        ControllerError::RotationNotCommitted => ControllerError::RotationNotCommitted,
        ControllerError::RotationAlreadyCommitted => ControllerError::RotationAlreadyCommitted,
        ControllerError::SignedRotationCannotBeAbandoned => {
            ControllerError::SignedRotationCannotBeAbandoned
        }
        ControllerError::ConflictingPendingInteraction => {
            ControllerError::ConflictingPendingInteraction
        }
        ControllerError::TelBatchSize { count, max } => {
            ControllerError::TelBatchSize { count, max }
        }
        ControllerError::InvalidRehydrationState => ControllerError::InvalidRehydrationState,
        ControllerError::SignerPositionUnaddressable { source } => {
            ControllerError::SignerPositionUnaddressable { source }
        }
    }
}

fn read_transferable_verifying_key<S: Signer>(
    signer: &S,
) -> Result<VerifyingKey<'static>, ControllerError<S::Error>> {
    let vk = signer
        .current_verifying_key()
        .map_err(|source| ControllerError::Custody { source })?;
    if !vk.as_matter().code().is_transferable() {
        return Err(ControllerError::NonTransferableKey);
    }
    Ok(vk)
}

fn validate_blake3_512_digests<E: core::error::Error>(
    digests: &[Digest<'_>],
) -> Result<(), ControllerError<E>> {
    if digests.is_empty() {
        return Err(ControllerError::MissingPreRotationCommitments);
    }
    validate_blake3_512_digests_optional(digests)
}

fn validate_blake3_512_digests_optional<E: core::error::Error>(
    digests: &[Digest<'_>],
) -> Result<(), ControllerError<E>> {
    if digests
        .iter()
        .any(|digest| *digest.as_matter().code() != DigestCode::Blake3_512)
    {
        return Err(ControllerError::WeakPreRotationDigest);
    }
    Ok(())
}

fn sole_signer_reach<E: core::error::Error>(
    threshold: &SigningThreshold,
    position: u32,
) -> Result<ThresholdVerdict, ControllerError<E>> {
    sole_signer_verdict(threshold, position)
        .map_err(|source| ControllerError::SignerPositionUnaddressable { source })
}

pub(crate) fn locate_active_key_index<E: core::error::Error>(
    keys: &[VerifyingKey<'_>],
    target: &VerifyingKey<'_>,
) -> Result<u32, ControllerError<E>> {
    for (idx, key) in keys.iter().enumerate() {
        if key == target {
            return u32::try_from(idx).map_err(|_err| ControllerError::SignerKeyNotActive);
        }
    }
    Err(ControllerError::SignerKeyNotActive)
}

fn validate_kel_identity<E: core::error::Error>(
    controller: &ControllerLedger,
    verified_kel: &VerifiedKel,
) -> Result<(), ControllerError<E>> {
    let state = verified_kel.state();
    if !state.is_transferable() {
        return Err(ControllerError::NonTransferableIdentifier);
    }
    if state.prefix() != controller.aid.as_identifier() {
        return Err(ControllerError::AidMismatch);
    }
    if state.delegator() != controller.delegator().map(ControllerAid::as_identifier) {
        return Err(ControllerError::DelegatorMismatch);
    }
    Ok(())
}

fn validate_kel_matches_controller<E: core::error::Error>(
    controller: &ControllerLedger,
    verified_kel: &VerifiedKel,
) -> Result<(), ControllerError<E>> {
    validate_kel_identity(controller, verified_kel)?;
    let state = verified_kel.state();
    let head_sn = SequenceNo::new(state.sn().value());
    if head_sn != controller.committed_sn() {
        return Err(ControllerError::StaleKelHead {
            expected_sn: controller.committed_sn(),
            actual_sn: head_sn,
        });
    }
    if state.latest_said() != controller.latest_said.as_said() {
        return Err(ControllerError::KelHeadMismatch);
    }
    Ok(())
}
