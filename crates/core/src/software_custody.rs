//! In-memory software [`Signer`] and [`RotationCustody`]: deterministic generation
//! derivation from one seed, an authenticated promotion ticket, an equivocation latch, and
//! restart recovery from a non-secret checkpoint.

mod derivation;
mod resume;

use alloc::string::String;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::{Cigar, Siger};
use core::fmt;
use keri_codec::Deserialize as _;
use keri_events::{Digest, KeriEvent, RotationEvent, VerifyingKey};
use selo_verify::DEFAULT_CESR_FRAME_LIMITS;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::custody::{
    AbandonJustification, AbandonOrder, AbandonReceipt, CustodyPhase, PromotionOrder,
    PromotionReceipt, PromotionTicket, RotationCustody, SignStagedOrder, Signer,
    StageRotationOrder, StagedAbandonTarget, StagedKeyMaterial,
};
use crate::error::CustodyError;
use crate::identifiers::{ControllerAid, EventSaid, SequenceNo, identifier_qb64};
use crate::key_algorithm::{KeyAlgorithm, KeyTransferability};
use crate::rotation::{MAX_PREPARABLE_GENERATION, RotationCommandId};
use crate::secret_seed::SecretSeed;
use crate::software_key_pair::SoftwareKeyPair;
use crate::{CommitmentMatch, verify_pre_rotation_commitment};
use derivation::{TicketInputs, compute_promotion_ticket, derive_generation_keypair};
use resume::{resume_active_slot, resume_staged_slot, validate_checkpoint_invariants};

enum ActiveKeySlot {
    Available(SoftwareKeyPair),
    RecoveryPending,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedRotationLatch {
    rotation_said_qb64: String,
    payload_blake3_256: [u8; 32],
    index: u32,
    ondex: u32,
}

impl SignedRotationLatch {
    fn matches(&self, said_qb64: &str, payload_digest: &[u8; 32], index: u32, ondex: u32) -> bool {
        self.rotation_said_qb64 == said_qb64
            && bool::from(self.payload_blake3_256.ct_eq(payload_digest))
            && self.index == index
            && self.ondex == ondex
    }
}

struct StagedRotationSlot {
    command_id: RotationCommandId,
    aid_qb64: String,
    prior_said_qb64: String,
    next_sn: u128,
    next_key_algorithm: KeyAlgorithm,
    staged_next_next: SoftwareKeyPair,
    next_key_commitment: Digest<'static>,
    ticket: PromotionTicket,
    signed_latch: Option<SignedRotationLatch>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagedCheckpoint {
    command_id: RotationCommandId,
    aid_qb64: String,
    prior_said_qb64: String,
    next_sn: u128,
    next_key_algorithm: KeyAlgorithm,
    staged_verifying_key_qb64: String,
    ticket: PromotionTicket,
    signed_latch: Option<SignedRotationLatch>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PromotedRecord {
    command_id: RotationCommandId,
    aid_qb64: String,
    prior_said_qb64: String,
    next_sn: u128,
    prior_active_generation: u64,
    next_key_algorithm: KeyAlgorithm,
    rotation_said_qb64: String,
    ticket: PromotionTicket,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AbandonedRecord {
    command_id: RotationCommandId,
    aid_qb64: String,
    prior_said_qb64: String,
    next_sn: u128,
    active_generation: u64,
    next_key_algorithm: KeyAlgorithm,
    ticket: PromotionTicket,
}

/// Non-secret checkpoint capturing [`SoftwareCustody`] state for durable restart recovery.
///
/// Contains zero private key material and embeds expected public verifying keys so
/// [`SoftwareCustody::resume`] fails closed on wrong derivation seeds or mismatched keys.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoftwareCustodyCheckpoint {
    active_generation: u64,
    active_algorithm: Option<KeyAlgorithm>,
    active_verifying_key_qb64: Option<String>,
    next_algorithm: KeyAlgorithm,
    next_verifying_key_qb64: String,
    staged: Option<StagedCheckpoint>,
    last_promoted: Option<PromotedRecord>,
    last_abandoned: Option<AbandonedRecord>,
}

/// In-memory software [`Signer`] + [`RotationCustody`] implementation with deterministic
/// keyed `BLAKE3` generation derivation, `zeroize`/`secrecy`/`subtle` hygiene, low-$S$
/// P-256 signing, equivocation latching, and idempotent restart recovery.
pub struct SoftwareCustody {
    active: ActiveKeySlot,
    next: SoftwareKeyPair,
    derivation_seed: SecretSeed,
    active_generation: u64,
    staged: Option<StagedRotationSlot>,
    last_promoted: Option<PromotedRecord>,
    last_abandoned: Option<AbandonedRecord>,
}

impl fmt::Debug for SoftwareCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareCustody")
            .field("active_generation", &self.active_generation)
            .field("phase", &self.phase())
            .field(
                "next_verifying_key",
                &self.next.verifying_key_ref().to_qb64(),
            )
            .finish_non_exhaustive()
    }
}

impl SoftwareCustody {
    /// Initialize a deterministic software custody instance at generation `0` from `master_seed`.
    ///
    /// # Errors
    /// Returns [`CustodyError`] if key derivation or CESR encoding fails.
    pub fn from_seed(
        algorithm: KeyAlgorithm,
        master_seed: SecretSeed,
    ) -> Result<Self, CustodyError> {
        let active = derive_generation_keypair(&master_seed, 0, algorithm)?;
        let next = derive_generation_keypair(&master_seed, 1, algorithm)?;
        Ok(Self {
            active: ActiveKeySlot::Available(active),
            next,
            derivation_seed: master_seed,
            active_generation: 0,
            staged: None,
            last_promoted: None,
            last_abandoned: None,
        })
    }

    /// Initialize a software custody instance with explicit initial active and pre-rotated
    /// next key pairs plus `derivation_seed` for subsequent staged rotations.
    ///
    /// # Errors
    /// Returns [`CustodyError::NonTransferableKey`] if either key pair is non-transferable.
    pub fn with_initial_keys(
        active: SoftwareKeyPair,
        next: SoftwareKeyPair,
        derivation_seed: SecretSeed,
    ) -> Result<Self, CustodyError> {
        if active.transferability() != KeyTransferability::Transferable
            || next.transferability() != KeyTransferability::Transferable
        {
            return Err(CustodyError::NonTransferableKey);
        }
        Ok(Self {
            active: ActiveKeySlot::Available(active),
            next,
            derivation_seed,
            active_generation: 0,
            staged: None,
            last_promoted: None,
            last_abandoned: None,
        })
    }

    /// Initialize a recovery-mode software custody instance for lost-device recovery (HLD §4.3).
    ///
    /// Holds only the recovered pre-rotated `recovered_next` key (`active_generation + 1`);
    /// ordinary signing calls fail with [`CustodyError::ActiveKeyUnavailable`] until the
    /// recovery rotation commits and promotes `recovered_next` into active custody.
    ///
    /// # Errors
    /// Returns [`CustodyError::NonTransferableKey`] or [`CustodyError::GenerationOverflow`].
    pub fn for_recovery(
        active_generation: u64,
        recovered_next: SoftwareKeyPair,
        derivation_seed: SecretSeed,
    ) -> Result<Self, CustodyError> {
        if recovered_next.transferability() != KeyTransferability::Transferable {
            return Err(CustodyError::NonTransferableKey);
        }
        if active_generation > MAX_PREPARABLE_GENERATION {
            return Err(CustodyError::GenerationOverflow);
        }
        Ok(Self {
            active: ActiveKeySlot::RecoveryPending,
            next: recovered_next,
            derivation_seed,
            active_generation,
            staged: None,
            last_promoted: None,
            last_abandoned: None,
        })
    }

    /// Capture a non-secret checkpoint suitable for durable persistence across restarts.
    #[must_use]
    pub fn checkpoint(&self) -> SoftwareCustodyCheckpoint {
        let (active_algorithm, active_verifying_key_qb64) = match &self.active {
            ActiveKeySlot::Available(pair) => (
                Some(pair.algorithm()),
                Some(pair.verifying_key_ref().to_qb64()),
            ),
            ActiveKeySlot::RecoveryPending => (None, None),
        };
        let staged = self.staged.as_ref().map(|slot| StagedCheckpoint {
            command_id: slot.command_id,
            aid_qb64: slot.aid_qb64.clone(),
            prior_said_qb64: slot.prior_said_qb64.clone(),
            next_sn: slot.next_sn,
            next_key_algorithm: slot.next_key_algorithm,
            staged_verifying_key_qb64: slot.staged_next_next.verifying_key_ref().to_qb64(),
            ticket: slot.ticket.clone(),
            signed_latch: slot.signed_latch.clone(),
        });
        SoftwareCustodyCheckpoint {
            active_generation: self.active_generation,
            active_algorithm,
            active_verifying_key_qb64,
            next_algorithm: self.next.algorithm(),
            next_verifying_key_qb64: self.next.verifying_key_ref().to_qb64(),
            staged,
            last_promoted: self.last_promoted.clone(),
            last_abandoned: self.last_abandoned.clone(),
        }
    }

    /// Reconstruct a [`SoftwareCustody`] instance from `derivation_seed` and a non-secret
    /// [`SoftwareCustodyCheckpoint`], verifying that re-derived public verifying keys,
    /// cross-field invariants, and all ticket MACs match the checkpoint.
    ///
    /// # Errors
    /// Returns [`CustodyError::InvalidCheckpoint`] if the seed, public keys, invariants,
    /// or authenticated tickets disagree with the checkpoint.
    pub fn resume(
        derivation_seed: SecretSeed,
        checkpoint: &SoftwareCustodyCheckpoint,
    ) -> Result<Self, CustodyError> {
        validate_checkpoint_invariants(&derivation_seed, checkpoint)?;
        let active = resume_active_slot(&derivation_seed, checkpoint)?;
        let next_gen = checkpoint
            .active_generation
            .checked_add(1)
            .ok_or(CustodyError::GenerationOverflow)?;
        let next =
            derive_generation_keypair(&derivation_seed, next_gen, checkpoint.next_algorithm)?;
        if next.verifying_key_ref().to_qb64() != checkpoint.next_verifying_key_qb64 {
            return Err(CustodyError::InvalidCheckpoint);
        }
        let staged = match &checkpoint.staged {
            Some(staged_cp) => Some(resume_staged_slot(
                &derivation_seed,
                checkpoint.active_generation,
                staged_cp,
            )?),
            None => None,
        };
        Ok(Self {
            active,
            next,
            derivation_seed,
            active_generation: checkpoint.active_generation,
            staged,
            last_promoted: checkpoint.last_promoted.clone(),
            last_abandoned: checkpoint.last_abandoned.clone(),
        })
    }

    /// Reconstruct a [`SoftwareCustody`] instance originally initialized via
    /// [`SoftwareCustody::for_recovery`] (where one key slot holds an external reserve
    /// recovery keypair rather than a key derived from `derivation_seed`).
    ///
    /// Supports both mid-recovery restarts (`RecoveryPending`: `external_key` supplies `next`)
    /// and post-recovery restarts (`Available`: `external_key` supplies `active`, while `next`
    /// is re-derived from `derivation_seed` at `active_generation + 1`).
    ///
    /// # Errors
    /// Returns [`CustodyError::NonTransferableKey`] if `external_key` is non-transferable,
    /// or [`CustodyError::InvalidCheckpoint`] if public keys, invariants, or ticket MACs mismatch.
    pub fn resume_with_external_key(
        derivation_seed: SecretSeed,
        external_key: SoftwareKeyPair,
        checkpoint: &SoftwareCustodyCheckpoint,
    ) -> Result<Self, CustodyError> {
        if external_key.transferability() != KeyTransferability::Transferable {
            return Err(CustodyError::NonTransferableKey);
        }
        validate_checkpoint_invariants(&derivation_seed, checkpoint)?;
        let (active, next) = match (
            checkpoint.active_algorithm,
            &checkpoint.active_verifying_key_qb64,
        ) {
            (None, None) => {
                if external_key.algorithm() != checkpoint.next_algorithm
                    || external_key.verifying_key_ref().to_qb64()
                        != checkpoint.next_verifying_key_qb64
                {
                    return Err(CustodyError::InvalidCheckpoint);
                }
                (ActiveKeySlot::RecoveryPending, external_key)
            }
            (Some(active_algo), Some(expected_active_vk)) => {
                if external_key.algorithm() != active_algo
                    || &external_key.verifying_key_ref().to_qb64() != expected_active_vk
                {
                    return Err(CustodyError::InvalidCheckpoint);
                }
                let next_gen = checkpoint
                    .active_generation
                    .checked_add(1)
                    .ok_or(CustodyError::GenerationOverflow)?;
                let derived_next = derive_generation_keypair(
                    &derivation_seed,
                    next_gen,
                    checkpoint.next_algorithm,
                )?;
                if derived_next.verifying_key_ref().to_qb64() != checkpoint.next_verifying_key_qb64
                {
                    return Err(CustodyError::InvalidCheckpoint);
                }
                (ActiveKeySlot::Available(external_key), derived_next)
            }
            _ => return Err(CustodyError::InvalidCheckpoint),
        };
        let staged = match &checkpoint.staged {
            Some(staged_cp) => Some(resume_staged_slot(
                &derivation_seed,
                checkpoint.active_generation,
                staged_cp,
            )?),
            None => None,
        };
        Ok(Self {
            active,
            next,
            derivation_seed,
            active_generation: checkpoint.active_generation,
            staged,
            last_promoted: checkpoint.last_promoted.clone(),
            last_abandoned: checkpoint.last_abandoned.clone(),
        })
    }

    /// Inspect the currently staged rotation's abandonment metadata and promotion ticket, if any.
    ///
    /// Enables safe recovery via [`crate::abandon_orphaned_rotation`] when a process crashed
    /// or signing was denied before [`crate::PendingRotation`] was persisted.
    #[must_use]
    pub fn staged_abandon_target(&self) -> Option<StagedAbandonTarget> {
        let slot = self.staged.as_ref()?;
        let signed_rotation_said = match &slot.signed_latch {
            Some(latch) => Some(EventSaid::parse(&latch.rotation_said_qb64).ok()?),
            None => None,
        };
        Some(StagedAbandonTarget {
            command_id: slot.command_id,
            aid: ControllerAid::parse(&slot.aid_qb64).ok()?,
            prior_said: EventSaid::parse(&slot.prior_said_qb64).ok()?,
            next_sn: SequenceNo::new(slot.next_sn),
            promotion_ticket: slot.ticket.clone(),
            signed_rotation_said,
        })
    }

    /// Current active key generation (`0` at inception).
    #[must_use]
    pub const fn active_generation(&self) -> u64 {
        self.active_generation
    }

    /// Current staging phase (`Idle` or `Staged`).
    #[must_use]
    pub const fn phase(&self) -> CustodyPhase {
        match &self.staged {
            None => CustodyPhase::Idle,
            Some(slot) => CustodyPhase::Staged {
                command_id: slot.command_id,
                next_sn: SequenceNo::new(slot.next_sn),
            },
        }
    }

    fn active_keypair(&self) -> Result<&SoftwareKeyPair, CustodyError> {
        match &self.active {
            ActiveKeySlot::Available(pair) => Ok(pair),
            ActiveKeySlot::RecoveryPending => Err(CustodyError::ActiveKeyUnavailable),
        }
    }
}

impl Signer for SoftwareCustody {
    type Error = CustodyError;

    fn current_verifying_key(&self) -> Result<VerifyingKey<'static>, Self::Error> {
        Ok(self.active_keypair()?.verifying_key())
    }

    fn sign_indexed(
        &self,
        payload: &[u8],
        index: u32,
        ondex: Option<u32>,
    ) -> Result<Siger<'static>, Self::Error> {
        self.active_keypair()?.sign_indexed(payload, index, ondex)
    }

    fn sign_unindexed(&self, payload: &[u8]) -> Result<Cigar<'static>, Self::Error> {
        self.active_keypair()?.sign_unindexed(payload)
    }
}

impl RotationCustody for SoftwareCustody {
    fn next_key_commitment(&self) -> Result<Digest<'static>, Self::Error> {
        self.next.pre_rotation_commitment()
    }

    fn stage_rotation(
        &mut self,
        order: &StageRotationOrder<'_>,
    ) -> Result<StagedKeyMaterial, Self::Error> {
        if let Some(slot) = &self.staged {
            return replay_or_reject_staged(slot, &self.next, order);
        }
        if let Some(promoted) = &self.last_promoted
            && promoted.command_id == order.command_id
        {
            return Err(CustodyError::CommandAlreadyFinalized);
        }
        if let Some(abandoned) = &self.last_abandoned
            && abandoned.command_id == order.command_id
        {
            return Err(CustodyError::CommandAlreadyAbandoned);
        }
        if self.active_generation > MAX_PREPARABLE_GENERATION {
            return Err(CustodyError::GenerationOverflow);
        }
        let next_next_gen = self.active_generation + 2;
        let staged_next_next = derive_generation_keypair(
            &self.derivation_seed,
            next_next_gen,
            order.next_key_algorithm,
        )?;
        let next_key_commitment = staged_next_next.pre_rotation_commitment()?;
        let aid_qb64 = order.aid.to_qb64();
        let prior_said_qb64 = order.prior_said.to_qb64();
        let ticket = compute_promotion_ticket(
            &self.derivation_seed,
            &TicketInputs {
                command_id: order.command_id,
                aid_qb64: &aid_qb64,
                prior_said_qb64: &prior_said_qb64,
                next_sn: order.next_sn.value(),
                active_generation: self.active_generation,
                next_key_algorithm: order.next_key_algorithm,
            },
        )?;
        let material = StagedKeyMaterial::new(
            self.next.verifying_key(),
            next_key_commitment.clone(),
            ticket.clone(),
        )?;
        self.staged = Some(StagedRotationSlot {
            command_id: order.command_id,
            aid_qb64,
            prior_said_qb64,
            next_sn: order.next_sn.value(),
            next_key_algorithm: order.next_key_algorithm,
            staged_next_next,
            next_key_commitment,
            ticket,
            signed_latch: None,
        });
        Ok(material)
    }

    fn sign_staged_rotation(
        &mut self,
        order: &SignStagedOrder<'_>,
    ) -> Result<Siger<'static>, Self::Error> {
        let Some(slot) = self.staged.as_mut() else {
            return Err(CustodyError::NoStagedRotation);
        };
        validate_sign_order_against_slot(slot, order)?;
        let event = KeriEvent::deserialize(order.payload, DEFAULT_CESR_FRAME_LIMITS.json)
            .map_err(|source| CustodyError::InvalidRotationPayload { source })?;
        let rotation = extract_rotation_body(&event)?;
        validate_rotation_body(slot, self.next.verifying_key_ref(), rotation, order)?;

        let said_qb64 = order.rotation_said.to_qb64();
        let payload_digest = *blake3::hash(order.payload).as_bytes();
        if let Some(latched) = &slot.signed_latch
            && !latched.matches(&said_qb64, &payload_digest, order.index, order.ondex)
        {
            return Err(CustodyError::ConflictingRotationPayload);
        }

        let sig = self
            .next
            .sign_indexed(order.payload, order.index, Some(order.ondex))?;
        if slot.signed_latch.is_none() {
            slot.signed_latch = Some(SignedRotationLatch {
                rotation_said_qb64: said_qb64,
                payload_blake3_256: payload_digest,
                index: order.index,
                ondex: order.ondex,
            });
        }
        Ok(sig)
    }

    fn promote_rotation(
        &mut self,
        order: &PromotionOrder<'_>,
    ) -> Result<PromotionReceipt, Self::Error> {
        if let Some(slot) = &self.staged {
            validate_promotion_order(slot, order)?;
            let prior_active_generation = self.active_generation;
            let next_gen = prior_active_generation
                .checked_add(1)
                .ok_or(CustodyError::GenerationOverflow)?;
            let Some(taken) = self.staged.take() else {
                return Err(CustodyError::NoStagedRotation);
            };
            let new_active = core::mem::replace(&mut self.next, taken.staged_next_next);
            self.active = ActiveKeySlot::Available(new_active);
            self.active_generation = next_gen;
            self.last_promoted = Some(PromotedRecord {
                command_id: taken.command_id,
                aid_qb64: taken.aid_qb64,
                prior_said_qb64: taken.prior_said_qb64,
                next_sn: taken.next_sn,
                prior_active_generation,
                next_key_algorithm: taken.next_key_algorithm,
                rotation_said_qb64: order.rotation_said.to_qb64(),
                ticket: taken.ticket,
            });
            return Ok(PromotionReceipt::Promoted);
        }
        if let Some(promoted) = &self.last_promoted
            && promoted.command_id == order.command_id
        {
            if promoted.aid_qb64 != order.aid.to_qb64() {
                return Err(CustodyError::AidMismatch);
            }
            if promoted.rotation_said_qb64 != order.rotation_said.to_qb64() {
                return Err(CustodyError::ConflictingRotationPayload);
            }
            if &promoted.ticket != order.promotion_ticket {
                return Err(CustodyError::TicketMismatch);
            }
            return Ok(PromotionReceipt::AlreadyPromoted);
        }
        Err(CustodyError::NoStagedRotation)
    }

    fn abandon_rotation(
        &mut self,
        order: &AbandonOrder<'_>,
    ) -> Result<AbandonReceipt, Self::Error> {
        if let Some(slot) = &self.staged {
            if slot.command_id != order.command_id {
                return Err(CustodyError::CommandMismatch);
            }
            if slot.aid_qb64 != order.aid.to_qb64() {
                return Err(CustodyError::AidMismatch);
            }
            if &slot.ticket != order.promotion_ticket {
                return Err(CustodyError::TicketMismatch);
            }
            if let Some(latched) = &slot.signed_latch {
                match &order.justification {
                    AbandonJustification::UnsignedStagedSlot => {
                        return Err(CustodyError::SignedRotationCannotBeAbandoned);
                    }
                    AbandonJustification::SupersededInKel {
                        committed_event_said,
                    } if committed_event_said.to_qb64() == latched.rotation_said_qb64 => {
                        return Err(CustodyError::SignedRotationCannotBeAbandoned);
                    }
                    AbandonJustification::SupersededInKel { .. } => {}
                }
            }
            let Some(taken) = self.staged.take() else {
                return Err(CustodyError::NoStagedRotation);
            };
            self.last_abandoned = Some(AbandonedRecord {
                command_id: taken.command_id,
                aid_qb64: taken.aid_qb64,
                prior_said_qb64: taken.prior_said_qb64,
                next_sn: taken.next_sn,
                active_generation: self.active_generation,
                next_key_algorithm: taken.next_key_algorithm,
                ticket: taken.ticket,
            });
            return Ok(AbandonReceipt::Abandoned);
        }
        if let Some(abandoned) = &self.last_abandoned
            && abandoned.command_id == order.command_id
        {
            if abandoned.aid_qb64 != order.aid.to_qb64() {
                return Err(CustodyError::AidMismatch);
            }
            if &abandoned.ticket != order.promotion_ticket {
                return Err(CustodyError::TicketMismatch);
            }
            return Ok(AbandonReceipt::AlreadyAbandoned);
        }
        Err(CustodyError::NoStagedRotation)
    }
}

fn replay_or_reject_staged(
    slot: &StagedRotationSlot,
    next_pair: &SoftwareKeyPair,
    order: &StageRotationOrder<'_>,
) -> Result<StagedKeyMaterial, CustodyError> {
    if slot.command_id == order.command_id
        && slot.aid_qb64 == order.aid.to_qb64()
        && slot.prior_said_qb64 == order.prior_said.to_qb64()
        && slot.next_sn == order.next_sn.value()
        && slot.next_key_algorithm == order.next_key_algorithm
    {
        return StagedKeyMaterial::new(
            next_pair.verifying_key(),
            slot.next_key_commitment.clone(),
            slot.ticket.clone(),
        );
    }
    Err(CustodyError::PendingRotationConflict)
}

fn validate_sign_order_against_slot(
    slot: &StagedRotationSlot,
    order: &SignStagedOrder<'_>,
) -> Result<(), CustodyError> {
    if slot.command_id != order.command_id {
        return Err(CustodyError::CommandMismatch);
    }
    if slot.aid_qb64 != order.aid.to_qb64() {
        return Err(CustodyError::AidMismatch);
    }
    if &slot.ticket != order.promotion_ticket {
        return Err(CustodyError::TicketMismatch);
    }
    Ok(())
}

fn extract_rotation_body<'a>(
    event: &'a KeriEvent<'a>,
) -> Result<&'a RotationEvent<'a>, CustodyError> {
    match event {
        KeriEvent::Rotation(rot) => Ok(rot),
        KeriEvent::DelegatedRotation(drt) => Ok(drt.rotation()),
        _ => Err(CustodyError::PayloadKeyMismatch),
    }
}

fn validate_rotation_body(
    slot: &StagedRotationSlot,
    expected_exposed_vk: &VerifyingKey<'_>,
    rotation: &RotationEvent<'_>,
    order: &SignStagedOrder<'_>,
) -> Result<(), CustodyError> {
    if identifier_qb64(rotation.prefix()) != slot.aid_qb64
        || rotation.prior_event_said().to_qb64() != slot.prior_said_qb64
        || rotation.sn().value() != slot.next_sn
        || rotation.said() != order.rotation_said.as_said()
    {
        return Err(CustodyError::PayloadKeyMismatch);
    }
    let Ok(key_idx) = usize::try_from(order.index) else {
        return Err(CustodyError::PayloadKeyMismatch);
    };
    if rotation.keys().get(key_idx) != Some(expected_exposed_vk) {
        return Err(CustodyError::PayloadKeyMismatch);
    }
    validate_rotation_commitments(rotation, slot.staged_next_next.verifying_key_ref())
}

fn validate_rotation_commitments(
    rotation: &RotationEvent<'_>,
    staged_next_next_vk: &VerifyingKey<'_>,
) -> Result<(), CustodyError> {
    if rotation.next_keys().is_empty() {
        return Err(CustodyError::PayloadCommitmentMismatch);
    }
    let mut contains_staged = false;
    for digest in rotation.next_keys() {
        if *digest.as_matter().code() != DigestCode::Blake3_512 {
            return Err(CustodyError::WeakPreRotationDigest);
        }
        let matched = verify_pre_rotation_commitment(staged_next_next_vk, digest)
            .map_err(|source| CustodyError::DigestComputation { source })?;
        if matched == CommitmentMatch::Matched {
            contains_staged = true;
        }
    }
    if !contains_staged {
        return Err(CustodyError::PayloadCommitmentMismatch);
    }
    Ok(())
}

fn validate_promotion_order(
    slot: &StagedRotationSlot,
    order: &PromotionOrder<'_>,
) -> Result<(), CustodyError> {
    if slot.command_id != order.command_id {
        return Err(CustodyError::CommandMismatch);
    }
    if slot.aid_qb64 != order.aid.to_qb64() {
        return Err(CustodyError::AidMismatch);
    }
    if &slot.ticket != order.promotion_ticket {
        return Err(CustodyError::TicketMismatch);
    }
    let Some(latched) = &slot.signed_latch else {
        return Err(CustodyError::RotationNotSigned);
    };
    if latched.rotation_said_qb64 != order.rotation_said.to_qb64() {
        return Err(CustodyError::ConflictingRotationPayload);
    }
    Ok(())
}
