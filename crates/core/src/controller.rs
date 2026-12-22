//! Pure sans-IO KERI controller lifecycle: `incept`, `delegate_incept`, `interact`,
//! and crash-safe 2-phase `prepare_rotation` / `finalize_rotation` / `abandon_rotation`.

use alloc::vec;
use alloc::vec::Vec;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Number;
use core::convert::Infallible;
use keri_codec::{
    DelegatedInceptionBuilder, DelegatedRotationBuilder, InceptionBuilder, InteractionBuilder,
    RotationBuilder, SerializedEvent,
};
use keri_events::{
    BasicPrefix, ConfigTrait, Digest, KeriEvent, Seal, SigningThreshold, ThresholdVerdict,
    VerifyingKey,
};
use selo_verify::VerifiedKel;

use crate::custody::{
    AbandonOrder, AbandonReceipt, PromotionOrder, RotationCustody, SignStagedOrder, Signer,
    StageRotationOrder, StagedAbandonTarget, StagedKeyMaterial,
};
use crate::error::{ControllerError, RotationTransitionError};
use crate::event_framing::{frame_with_single_sig, sign_and_frame_event};
use crate::identifiers::{
    ControllerAid, DeviceNodeAid, EventSaid, SequenceNo, SequenceOverflowError,
};
use crate::key_algorithm::KeyAlgorithm;
use crate::rotation::{
    FinalizedRotation, KelCommitProof, LastPromotedRotation, PendingRotation, PrepareOutcome,
    RotationCommandId, RotationKind, RotationLedger, RotationPhase,
};
use crate::sole_signer::sole_signer_verdict;
use crate::{CesrFrame, CommitmentMatch, verify_pre_rotation_commitment};
use subtle::ConstantTimeEq;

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

/// Strategy describing how the rotation's pre-rotated `n` commitments are assembled.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NextKeyStrategy {
    /// Custody derives/generates the primary `g + 2` key under `algorithm`, placing
    /// `[custody_next_digest, ...reserve_digests]` in `n` so custody and KEL stay synchronized.
    CustodyDerived {
        /// Algorithm for the newly pre-rotated `g + 2` key.
        algorithm: KeyAlgorithm,
        /// Additional `BLAKE3-512` reserve digests (e.g., offline Recovery Kit commitments).
        reserve_digests: Vec<Digest<'static>>,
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
    /// Plan a rotation under `command_id` deriving the next-next key using `next_key_algorithm`.
    #[must_use]
    pub fn new(command_id: RotationCommandId, next_key_algorithm: KeyAlgorithm) -> Self {
        Self {
            command_id,
            next_key_strategy: NextKeyStrategy::CustodyDerived {
                algorithm: next_key_algorithm,
                reserve_digests: Vec::new(),
                next_threshold: Some(SigningThreshold::Simple(1)),
            },
            witness_removals: Vec::new(),
            witness_additions: Vec::new(),
            witness_threshold: None,
            anchors: Vec::new(),
        }
    }

    /// Append reserve `BLAKE3-512` next-key digests alongside custody's derived `g + 2` digest.
    #[must_use]
    pub fn with_reserve_next_keys(
        mut self,
        reserve_digests: Vec<Digest<'static>>,
        next_threshold: Option<SigningThreshold>,
    ) -> Self {
        let NextKeyStrategy::CustodyDerived {
            reserve_digests: ref mut existing,
            next_threshold: ref mut existing_threshold,
            ..
        } = self.next_key_strategy;
        existing.extend(reserve_digests);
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

        match pending_rotation {
            None => rehydrate_idle(verified_kel, aid, delegator, last_promoted),
            Some(pending) => {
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
/// WITHOUT optimistically mutating `controller`.
///
/// Call [`ControllerLedger::observe_kel`] after the interaction commits in the verified KEL.
///
/// # Errors
/// Returns [`ControllerError`] if a rotation is currently `Prepared`, the identifier is
/// `EstablishmentOnly` or non-transferable, `verified_kel` disagrees with `controller`,
/// `signer`'s current key is not active in `verified_kel`, or signing/framing fails.
pub fn interact<S: Signer>(
    controller: &ControllerLedger,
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
    let signer_vk = signer
        .current_verifying_key()
        .map_err(|source| ControllerError::Custody { source })?;
    let key_index = locate_active_key_index(state.keys(), &signer_vk)?;
    if sole_signer_reach(state.threshold(), key_index)? == ThresholdVerdict::Unsatisfied {
        return Err(ControllerError::SigningThresholdUnsatisfied);
    }
    let next_sn = next_sequence(SequenceNo::new(state.sn().value()))?;
    let serialized = InteractionBuilder::new()
        .prefix(controller.aid.as_identifier().clone())
        .prior_event_said(state.latest_said().clone().into_static())
        .sn(next_sn.value())
        .anchors(anchors)
        .build()
        .map_err(|source| ControllerError::Codec { source })?;
    let frame = sign_and_frame_event(&serialized, signer, key_index, Some(key_index))?;
    Ok(AnchoredInteraction {
        aid: controller.aid.clone(),
        interaction_said: EventSaid::new(serialized.said().clone()),
        sn: next_sn,
        interaction_frame: frame,
    })
}

/// Phase 1 of crash-safe 2-phase rotation (`rot` for Root AIDs, `drt` for Delegated AIDs).
///
/// Stages the freshly pre-rotated `g + 2` key on `custody`, verifies that `custody`'s exposed
/// `g + 1` key opens `verified_kel.state().next_keys()` and satisfies `nt`, builds and signs
/// the canonical rotation frame using `g + 1` WITHOUT promoting `custody`'s active key `g`,
/// and persists [`PendingRotation`] inside `controller`.
///
/// Retrying with the exact same `command_id` and identical `plan` is idempotent; conflicting
/// commands or plans fail closed without overwriting the uncommitted rotation.
///
/// # Errors
/// Returns [`ControllerError`] on pending conflict, stale KEL, commitment mismatch,
/// weak digest, or custody denial.
pub fn prepare_rotation<C: RotationCustody>(
    controller: &mut ControllerLedger,
    custody: &mut C,
    verified_kel: &VerifiedKel,
    plan: &RotationPlan,
) -> Result<PendingRotation, ControllerError<C::Error>> {
    validate_kel_matches_controller(controller, verified_kel)?;
    let state = verified_kel.state();
    let next_sn = next_sequence(controller.committed_sn())?;

    let mut preview_ledger = controller.rotation_ledger;
    let outcome = preview_ledger
        .prepare(plan.command_id, next_sn)
        .map_err(|source| ControllerError::Transition { source })?;

    let NextKeyStrategy::CustodyDerived {
        algorithm: next_key_algorithm,
        reserve_digests,
        next_threshold,
    } = &plan.next_key_strategy;
    validate_blake3_512_digests_optional(reserve_digests)?;

    let pre_next_commitment = custody
        .next_key_commitment()
        .map_err(|source| ControllerError::Custody { source })?;
    pre_validate_commitment_and_plan(
        controller,
        &state,
        next_sn,
        &pre_next_commitment,
        reserve_digests,
        next_threshold.as_ref(),
        plan,
    )?;

    let stage_order = StageRotationOrder {
        command_id: plan.command_id,
        aid: &controller.aid,
        prior_said: &controller.latest_said,
        next_sn,
        next_key_algorithm: *next_key_algorithm,
    };
    let staged = custody
        .stage_rotation(&stage_order)
        .map_err(|source| ControllerError::Custody { source })?;
    let ondex = resolve_pre_rotation_ondex(&state, &staged)?;

    let mut next_keys = Vec::with_capacity(1 + reserve_digests.len());
    next_keys.push(staged.next_key_commitment().clone());
    next_keys.extend(reserve_digests.iter().cloned());
    validate_blake3_512_digests(&next_keys)?;

    let serialized = build_rotation_event(
        controller,
        state.witnesses(),
        next_sn,
        staged.exposed_verifying_key(),
        next_keys,
        next_threshold.as_ref(),
        plan,
    )?;

    if outcome == PrepareOutcome::IdempotentReplay {
        if let Some(existing) = &controller.pending_rotation {
            if serialized.said() != existing.rotation_said().as_said() {
                return Err(ControllerError::ConflictingRotationPlan);
            }
            return Ok(existing.clone());
        }
        return Err(ControllerError::InvalidRehydrationState);
    }

    let rotation_said = EventSaid::new(serialized.said().clone());
    let sign_order = SignStagedOrder {
        command_id: plan.command_id,
        aid: &controller.aid,
        rotation_said: &rotation_said,
        payload: serialized.as_bytes(),
        index: 0,
        ondex,
        promotion_ticket: staged.promotion_ticket(),
    };
    let sig = custody
        .sign_staged_rotation(&sign_order)
        .map_err(|source| ControllerError::Custody { source })?;
    let frame = frame_with_single_sig(&serialized, &sig)?;
    let pending = PendingRotation::new(plan.command_id, frame, staged.promotion_ticket().clone())
        .map_err(|source| ControllerError::Frame { source })?;

    controller.rotation_ledger = preview_ledger;
    controller.pending_rotation = Some(pending.clone());
    Ok(pending)
}

/// Phase 2 of crash-safe 2-phase rotation: verify that `verified_kel` committed the exact
/// pending rotation as its active establishment event before promoting `custody` from `g -> g + 1`.
///
/// Idempotent across crashes between `custody.promote_rotation` and persisting controller `Idle`.
///
/// # Errors
/// Returns [`ControllerError`] if `verified_kel` has not committed the exact rotation,
/// `command_id` mismatches, no rotation is pending/promoted for `command_id`, or `custody` denies.
pub fn finalize_rotation<C: RotationCustody>(
    controller: &mut ControllerLedger,
    custody: &mut C,
    verified_kel: &VerifiedKel,
    command_id: RotationCommandId,
) -> Result<FinalizedRotation, ControllerError<C::Error>> {
    validate_kel_identity(controller, verified_kel)?;
    let state = verified_kel.state();

    if let Some(pending) = controller.pending_rotation.clone() {
        return finalize_prepared_rotation(controller, custody, verified_kel, &pending, command_id);
    }
    if let Some(promoted) = controller.last_promoted.clone()
        && promoted.command_id() == command_id
    {
        let committed_ev = verified_kel.event_at(promoted.committed_sn().value());
        let proof = match committed_ev {
            Some(ev) if ev.coordinate().said() == promoted.rotation_said().as_said() => {
                KelCommitProof::Committed
            }
            _ => KelCommitProof::NotCommitted,
        };
        let receipt = controller
            .rotation_ledger
            .finalize(command_id, SequenceNo::new(state.sn().value()), proof)
            .map_err(|source| ControllerError::Transition { source })?;
        return Ok(FinalizedRotation {
            command_id,
            aid: controller.aid.clone(),
            rotation_said: promoted.rotation_said().clone(),
            committed_sn: promoted.committed_sn(),
            active_generation: promoted.promoted_generation(),
            receipt,
        });
    }
    Err(ControllerError::Transition {
        source: RotationTransitionError::NoPendingRotation,
    })
}

/// Abandon an uncommitted prepared rotation after confirming `verified_kel` has NOT committed it.
///
/// Refuses to abandon if `verified_kel` is stale, belongs to a different AID, disagrees on
/// `prior_said`, or already committed `pending.rotation_said()` at `pending.next_sn()`.
///
/// # Trust Scope
///
/// Because `selo-core` is sans-IO, callers MUST supply a fresh, witness-quorum `VerifiedKel`
/// confirming that the prepared rotation frame was rejected, superseded, or never transmitted
/// before calling `abandon_rotation`. Abandoning against a stale cached KEL while the prepared
/// rotation frame is still in flight on the network risks KERI self-duplicity.
///
/// # Errors
/// Returns [`ControllerError`] if no matching rotation is prepared, `verified_kel` is stale
/// or already committed the rotation, or `custody` denies abandonment.
pub fn abandon_rotation<C: RotationCustody>(
    controller: &mut ControllerLedger,
    custody: &mut C,
    verified_kel: &VerifiedKel,
    command_id: RotationCommandId,
) -> Result<AbandonReceipt, ControllerError<C::Error>> {
    let Some(pending) = controller.pending_rotation.clone() else {
        return Err(ControllerError::Transition {
            source: RotationTransitionError::NoPendingRotation,
        });
    };
    if pending.command_id() != command_id {
        return Err(ControllerError::Transition {
            source: RotationTransitionError::CommandMismatch,
        });
    }
    validate_kel_identity(controller, verified_kel)?;
    let state = verified_kel.state();
    let expected_prior_sn = controller.committed_sn();
    let head_sn = SequenceNo::new(state.sn().value());
    if head_sn < expected_prior_sn {
        return Err(ControllerError::StaleKelHead {
            expected_sn: expected_prior_sn,
            actual_sn: head_sn,
        });
    }
    let Some(prior_ev) = verified_kel.event_at(expected_prior_sn.value()) else {
        return Err(ControllerError::KelHeadMismatch);
    };
    if prior_ev.coordinate().said() != pending.prior_said().as_said() {
        return Err(ControllerError::KelHeadMismatch);
    }

    let already_committed = matches!(
        verified_kel.event_at(pending.next_sn().value()),
        Some(ev) if ev.coordinate().aid() == pending.aid().as_identifier()
            && ev.coordinate().said() == pending.rotation_said().as_said()
    );
    if already_committed {
        return Err(ControllerError::RotationAlreadyCommitted);
    }

    let mut preview_ledger = controller.rotation_ledger;
    preview_ledger
        .abandon(command_id, KelCommitProof::NotCommitted)
        .map_err(|source| ControllerError::Transition { source })?;

    let order = AbandonOrder {
        command_id,
        aid: &controller.aid,
        promotion_ticket: pending.promotion_ticket(),
    };
    let receipt = custody
        .abandon_rotation(&order)
        .map_err(|source| ControllerError::Custody { source })?;

    controller.rotation_ledger = preview_ledger;
    controller.pending_rotation = None;
    Ok(receipt)
}

/// Abandon an orphaned staged custody slot (where `controller` is `Idle` because a crash or
/// signing denial occurred before [`PendingRotation`] was persisted) after confirming against
/// a fresh witness-quorum `verified_kel` that `target.next_sn()` has NOT committed.
///
/// # Trust Scope
///
/// Callers MUST supply a fresh, witness-quorum `VerifiedKel` confirming no event has committed
/// at `target.next_sn()` and that the staged rotation was never transmitted or was rejected.
///
/// # Errors
/// Returns [`ControllerError`] if `controller` already holds a `PendingRotation` (use
/// [`abandon_rotation`] instead), `verified_kel` disagrees with `controller`/`target` or has
/// already committed an event at `target.next_sn()`, or `custody` rejects abandonment.
pub fn abandon_orphaned_rotation<C: RotationCustody>(
    controller: &ControllerLedger,
    custody: &mut C,
    verified_kel: &VerifiedKel,
    target: &StagedAbandonTarget,
) -> Result<AbandonReceipt, ControllerError<C::Error>> {
    if controller.pending_rotation.is_some() {
        return Err(ControllerError::Transition {
            source: RotationTransitionError::PendingRotationConflict,
        });
    }
    if target.aid() != &controller.aid {
        return Err(ControllerError::AidMismatch);
    }
    validate_kel_identity(controller, verified_kel)?;
    let expected_next_sn = next_sequence(controller.committed_sn())?;
    if target.next_sn() != expected_next_sn {
        return Err(ControllerError::Transition {
            source: RotationTransitionError::SequenceMismatch {
                expected: expected_next_sn,
                actual: target.next_sn(),
            },
        });
    }
    let head_sn = SequenceNo::new(verified_kel.state().sn().value());
    if head_sn < controller.committed_sn() {
        return Err(ControllerError::StaleKelHead {
            expected_sn: controller.committed_sn(),
            actual_sn: head_sn,
        });
    }
    let Some(prior_ev) = verified_kel.event_at(controller.committed_sn().value()) else {
        return Err(ControllerError::KelHeadMismatch);
    };
    if prior_ev.coordinate().said() != target.prior_said().as_said() {
        return Err(ControllerError::KelHeadMismatch);
    }
    if verified_kel.event_at(target.next_sn().value()).is_some() {
        return Err(ControllerError::RotationAlreadyCommitted);
    }

    let order = AbandonOrder {
        command_id: target.command_id(),
        aid: &controller.aid,
        promotion_ticket: target.promotion_ticket(),
    };
    custody
        .abandon_rotation(&order)
        .map_err(|source| ControllerError::Custody { source })
}

fn finalize_prepared_rotation<C: RotationCustody>(
    controller: &mut ControllerLedger,
    custody: &mut C,
    verified_kel: &VerifiedKel,
    pending: &PendingRotation,
    command_id: RotationCommandId,
) -> Result<FinalizedRotation, ControllerError<C::Error>> {
    if pending.command_id() != command_id {
        return Err(ControllerError::Transition {
            source: RotationTransitionError::CommandMismatch,
        });
    }
    let established_sn = SequenceNo::new(verified_kel.state().last_establishment().sn.value());
    let committed_active = verified_kel
        .event_at(pending.next_sn().value())
        .is_some_and(|ev| ev.coordinate().said() == pending.rotation_said().as_said());
    if !committed_active || established_sn != pending.next_sn() {
        return Err(ControllerError::RotationNotCommitted);
    }

    let mut preview_ledger = controller.rotation_ledger;
    preview_ledger
        .finalize(command_id, established_sn, KelCommitProof::Committed)
        .map_err(|source| ControllerError::Transition { source })?;

    let order = PromotionOrder {
        command_id,
        aid: pending.aid(),
        rotation_said: pending.rotation_said(),
        promotion_ticket: pending.promotion_ticket(),
    };
    let receipt = custody
        .promote_rotation(&order)
        .map_err(|source| ControllerError::Custody { source })?;

    controller.rotation_ledger = preview_ledger;
    controller.pending_rotation = None;
    controller.last_est_said = pending.rotation_said().clone();
    controller.latest_said = pending.rotation_said().clone();
    let committed_sn = pending.next_sn();
    let active_generation = controller.active_generation();
    controller.last_promoted = Some(LastPromotedRotation::new(
        command_id,
        active_generation,
        committed_sn,
        pending.rotation_said().clone(),
    ));
    controller
        .observe_kel(verified_kel)
        .map_err(lift_infallible_error)?;

    Ok(FinalizedRotation {
        command_id,
        aid: controller.aid.clone(),
        rotation_said: pending.rotation_said().clone(),
        committed_sn,
        active_generation,
        receipt,
    })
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

fn locate_active_key_index<E: core::error::Error>(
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

fn resolve_pre_rotation_ondex<E: core::error::Error>(
    state: &keri::KeyState<'_>,
    staged: &StagedKeyMaterial,
) -> Result<u32, ControllerError<E>> {
    for (idx, digest) in state.next_keys().iter().enumerate() {
        let matched = verify_pre_rotation_commitment(staged.exposed_verifying_key(), digest)
            .map_err(|source| ControllerError::Digest { source })?;
        if matched == CommitmentMatch::Matched {
            let Ok(ondex) = u32::try_from(idx) else {
                return Err(ControllerError::PreRotationCommitmentMismatch);
            };
            if sole_signer_reach(state.next_threshold(), ondex)? == ThresholdVerdict::Unsatisfied {
                return Err(ControllerError::PreRotationThresholdUnsatisfied);
            }
            return Ok(ondex);
        }
    }
    Err(ControllerError::PreRotationCommitmentMismatch)
}

fn pre_validate_commitment_and_plan<E: core::error::Error>(
    controller: &ControllerLedger,
    state: &keri::KeyState<'_>,
    next_sn: SequenceNo,
    pre_next_commitment: &Digest<'static>,
    reserve_digests: &[Digest<'static>],
    next_threshold: Option<&SigningThreshold>,
    plan: &RotationPlan,
) -> Result<(), ControllerError<E>> {
    if state
        .next_keys()
        .iter()
        .all(|d| *d.as_matter().code() == DigestCode::Blake3_512)
    {
        let matched_idx = state
            .next_keys()
            .iter()
            .enumerate()
            .find(|(_, d)| {
                bool::from(
                    d.as_matter()
                        .raw()
                        .ct_eq(pre_next_commitment.as_matter().raw()),
                )
            })
            .map(|(idx, _)| idx);
        let Some(idx) = matched_idx else {
            return Err(ControllerError::PreRotationCommitmentMismatch);
        };
        let Ok(ondex) = u32::try_from(idx) else {
            return Err(ControllerError::PreRotationCommitmentMismatch);
        };
        if sole_signer_reach(state.next_threshold(), ondex)? == ThresholdVerdict::Unsatisfied {
            return Err(ControllerError::PreRotationThresholdUnsatisfied);
        }
    }
    if let Some(sample_vk) = state.keys().first() {
        let mut dry_next_keys = Vec::with_capacity(1 + reserve_digests.len());
        dry_next_keys.push(pre_next_commitment.clone());
        dry_next_keys.extend(reserve_digests.iter().cloned());
        let _ = build_rotation_event(
            controller,
            state.witnesses(),
            next_sn,
            &sample_vk.clone().into_static(),
            dry_next_keys,
            next_threshold,
            plan,
        )?;
    }
    Ok(())
}

fn build_rotation_event<E: core::error::Error>(
    controller: &ControllerLedger,
    prior_witnesses: &[BasicPrefix<'_>],
    next_sn: SequenceNo,
    exposed_verifying_key: &VerifyingKey<'static>,
    next_keys: Vec<Digest<'static>>,
    next_threshold: Option<&SigningThreshold>,
    plan: &RotationPlan,
) -> Result<SerializedEvent, ControllerError<E>> {
    let owned_prior_wits: Vec<BasicPrefix<'static>> = prior_witnesses
        .iter()
        .cloned()
        .map(BasicPrefix::into_static)
        .collect();
    let effective_nt = next_threshold
        .cloned()
        .unwrap_or(SigningThreshold::Simple(1));
    if controller.delegator.is_some() {
        let mut builder = DelegatedRotationBuilder::new()
            .prefix(controller.aid.as_identifier().clone())
            .prior_event_said(controller.latest_said.as_said().clone())
            .keys(vec![exposed_verifying_key.clone()])
            .prior_witnesses(owned_prior_wits)
            .sn(next_sn.value())
            .threshold(SigningThreshold::Simple(1))
            .next_keys(next_keys)
            .next_threshold(effective_nt)
            .witness_removals(plan.witness_removals.clone())
            .witness_additions(plan.witness_additions.clone())
            .anchors(plan.anchors.clone());
        if let Some(bt) = plan.witness_threshold {
            builder = builder.witness_threshold(bt);
        }
        return builder
            .build()
            .map_err(|source| ControllerError::Codec { source });
    }
    let mut builder = RotationBuilder::new()
        .prefix(controller.aid.as_identifier().clone())
        .prior_event_said(controller.latest_said.as_said().clone())
        .keys(vec![exposed_verifying_key.clone()])
        .prior_witnesses(owned_prior_wits)
        .sn(next_sn.value())
        .threshold(SigningThreshold::Simple(1))
        .next_keys(next_keys)
        .next_threshold(effective_nt)
        .witness_removals(plan.witness_removals.clone())
        .witness_additions(plan.witness_additions.clone())
        .anchors(plan.anchors.clone());
    if let Some(bt) = plan.witness_threshold {
        builder = builder.witness_threshold(bt);
    }
    builder
        .build()
        .map_err(|source| ControllerError::Codec { source })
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

fn validate_last_promoted_in_kel(
    verified_kel: &VerifiedKel,
    last_promoted: Option<&LastPromotedRotation>,
) -> Result<(), ControllerError<Infallible>> {
    let Some(promoted) = last_promoted else {
        return Ok(());
    };
    let Some(ev) = verified_kel.event_at(promoted.committed_sn().value()) else {
        return Err(ControllerError::InvalidRehydrationState);
    };
    if !matches!(
        ev.event(),
        KeriEvent::Rotation(_) | KeriEvent::DelegatedRotation(_)
    ) {
        return Err(ControllerError::InvalidRehydrationState);
    }
    if ev.coordinate().said() != promoted.rotation_said().as_said() {
        return Err(ControllerError::InvalidRehydrationState);
    }
    let expected_gen = count_rotations_up_to(verified_kel, promoted.committed_sn())?;
    if promoted.promoted_generation() != expected_gen {
        return Err(ControllerError::InvalidRehydrationState);
    }
    Ok(())
}

fn rehydrate_idle(
    verified_kel: &VerifiedKel,
    aid: ControllerAid,
    delegator: Option<ControllerAid>,
    last_promoted: Option<LastPromotedRotation>,
) -> Result<ControllerLedger, ControllerError<Infallible>> {
    let state = verified_kel.state();
    let committed_sn = SequenceNo::new(state.sn().value());
    let active_generation = count_rotations_up_to(verified_kel, committed_sn)?;
    let rotation_ledger = RotationLedger::from_parts(
        RotationPhase::Idle {
            active_generation,
            committed_sn,
        },
        last_promoted
            .as_ref()
            .map(LastPromotedRotation::ledger_record),
        None,
    )
    .map_err(|source| ControllerError::Transition { source })?;
    Ok(ControllerLedger {
        aid,
        delegator,
        latest_said: EventSaid::new(state.latest_said().clone().into_static()),
        last_est_said: EventSaid::new(state.last_establishment().said.clone().into_static()),
        rotation_ledger,
        pending_rotation: None,
        last_promoted,
    })
}

fn rehydrate_prepared(
    verified_kel: &VerifiedKel,
    aid: ControllerAid,
    delegator: Option<ControllerAid>,
    pending: PendingRotation,
    last_promoted: Option<LastPromotedRotation>,
) -> Result<ControllerLedger, ControllerError<Infallible>> {
    if pending.aid() != &aid {
        return Err(ControllerError::AidMismatch);
    }
    let expected_kind = if delegator.is_some() {
        RotationKind::Delegated
    } else {
        RotationKind::Direct
    };
    if pending.kind() != expected_kind {
        return Err(ControllerError::DelegatorMismatch);
    }
    let Some(prior_sn) = pending
        .next_sn()
        .value()
        .checked_sub(1)
        .map(SequenceNo::new)
    else {
        return Err(ControllerError::InvalidRehydrationState);
    };
    let Some(prior_ev) = verified_kel.event_at(prior_sn.value()) else {
        return Err(ControllerError::InvalidRehydrationState);
    };
    if prior_ev.coordinate().said() != pending.prior_said().as_said() {
        return Err(ControllerError::KelHeadMismatch);
    }
    let active_generation = count_rotations_up_to(verified_kel, prior_sn)?;
    let last_est_said = latest_establishment_said_up_to(verified_kel, prior_sn)?;
    let rotation_ledger = RotationLedger::from_parts(
        RotationPhase::Prepared {
            active_generation,
            committed_sn: prior_sn,
            command_id: pending.command_id(),
            next_sn: pending.next_sn(),
        },
        last_promoted
            .as_ref()
            .map(LastPromotedRotation::ledger_record),
        None,
    )
    .map_err(|source| ControllerError::Transition { source })?;
    Ok(ControllerLedger {
        aid,
        delegator,
        latest_said: EventSaid::new(prior_ev.coordinate().said().clone()),
        last_est_said,
        rotation_ledger,
        pending_rotation: Some(pending),
        last_promoted,
    })
}

fn count_rotations_up_to(
    verified_kel: &VerifiedKel,
    max_sn: SequenceNo,
) -> Result<u64, ControllerError<Infallible>> {
    let mut rotations: u64 = 0;
    for ev in verified_kel.events() {
        if ev.coordinate().sn().value() > max_sn.value() {
            break;
        }
        if matches!(
            ev.event(),
            KeriEvent::Rotation(_) | KeriEvent::DelegatedRotation(_)
        ) {
            rotations = rotations
                .checked_add(1)
                .ok_or(ControllerError::Transition {
                    source: RotationTransitionError::GenerationOverflow,
                })?;
        }
    }
    Ok(rotations)
}

fn latest_establishment_said_up_to(
    verified_kel: &VerifiedKel,
    max_sn: SequenceNo,
) -> Result<EventSaid, ControllerError<Infallible>> {
    let mut latest: Option<EventSaid> = None;
    for ev in verified_kel.events() {
        let sn = ev.coordinate().sn().value();
        if sn > max_sn.value() {
            break;
        }
        if matches!(
            ev.event(),
            KeriEvent::Inception(_)
                | KeriEvent::DelegatedInception(_)
                | KeriEvent::Rotation(_)
                | KeriEvent::DelegatedRotation(_)
        ) {
            latest = Some(EventSaid::new(ev.coordinate().said().clone()));
        }
    }
    latest.ok_or(ControllerError::InvalidRehydrationState)
}
