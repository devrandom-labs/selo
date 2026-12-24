//! Detached `rct` receipt verification and canonical witness receipt accumulation.
//!
//! Honors the ECDSA P-256 malleability law: witness receipts and endorser sets are
//! deduplicated strictly by canonical `(witness_aid, event_said)` / `WitnessIndex`
//! and canonical identifier coordinates, never by raw signature bytes.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use cesr::core::indexer::builder::IndexerBuilder;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::CesrCode;
use cesr::core::primitives::{Cigar, Siger};
use cesr::crypto::{SignatureAlgorithm, verify};
use keri::{ReceiptError, ReceiptedEvent, TransferableEndorsement, WitnessIndex, Witnessing};
use keri_codec::{ReceiptCouple, ReceiptMessage, TransferableReceipt};
use keri_events::{BasicPrefix, Identifier, Toad};

use crate::VerificationPolicy;
use crate::error::{VerifyError, WitnessCoupleError};
use crate::event_authentication::establishment_authority;
use crate::event_coordinate::EventCoordinate;
use crate::kel::{VerifiedEvent, VerifiedKel};
use crate::signature_budget::SignatureBudget;
use crate::stream_bounds::check_frame_size;

/// Pure threshold verdict used for witness quorum checks and bounded verification proofs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WitnessThresholdVerdict {
    /// Both the event's governing TOAD and the caller's policy minimum are satisfied.
    Satisfied,
    /// Distinct verified witnesses fell short of the event's governing TOAD.
    BelowGoverningToad {
        /// Distinct verified governing witnesses.
        valid: usize,
        /// Event's governing TOAD.
        required: u32,
    },
    /// Governing TOAD or verified witness count fell short of the caller's policy floor.
    BelowPolicyMinimum,
}

/// Pure, heap-free witness threshold check shared across verification and Kani proofs.
#[must_use]
pub(crate) const fn check_witness_thresholds(
    distinct_verified: usize,
    governing_toad: u32,
    policy_min_witnesses: u32,
) -> WitnessThresholdVerdict {
    if (distinct_verified as u128) < (governing_toad as u128) {
        return WitnessThresholdVerdict::BelowGoverningToad {
            valid: distinct_verified,
            required: governing_toad,
        };
    }
    if governing_toad < policy_min_witnesses
        || (distinct_verified as u128) < (policy_min_witnesses as u128)
    {
        return WitnessThresholdVerdict::BelowPolicyMinimum;
    }
    WitnessThresholdVerdict::Satisfied
}

/// Cryptographically verified detached receipt (`rct`) for one accepted KERI event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedReceipt {
    coordinate: EventCoordinate,
    witness_indices: BTreeSet<WitnessIndex>,
    witness_aids: Vec<BasicPrefix<'static>>,
    non_witness_endorsers: Vec<BasicPrefix<'static>>,
    transferable_endorsers: Vec<EventCoordinate>,
}

impl VerifiedReceipt {
    /// Canonical `(aid, sn, event_said)` coordinate named by this receipt.
    #[must_use]
    pub const fn coordinate(&self) -> &EventCoordinate {
        &self.coordinate
    }

    /// Distinct verified governing witness positions (`WitnessIndex`), canonically deduplicated.
    #[must_use]
    pub const fn witness_indices(&self) -> &BTreeSet<WitnessIndex> {
        &self.witness_indices
    }

    /// Distinct verified governing witness prefixes in deterministic index order.
    #[must_use]
    pub fn witness_aids(&self) -> &[BasicPrefix<'static>] {
        &self.witness_aids
    }

    /// Distinct cryptographically verified non-witness non-transferable endorsers (e.g. watchers).
    #[must_use]
    pub fn non_witness_endorsers(&self) -> &[BasicPrefix<'static>] {
        &self.non_witness_endorsers
    }

    /// Distinct cryptographically verified transferable endorser establishment coordinates.
    #[must_use]
    pub fn transferable_endorsers(&self) -> &[EventCoordinate] {
        &self.transferable_endorsers
    }
}

/// Canonical witness receipt accumulator for one accepted KERI event.
///
/// Deduplicates receipts strictly by governing `WitnessIndex` (bijective with
/// `(witness_aid, event_said)`), never by raw signature bytes, preventing ECDSA P-256
/// low-S/high-S malleability from double-counting a single witness.
#[derive(Clone, Debug)]
pub struct WitnessReceiptSet {
    coordinate: EventCoordinate,
    governing_witnesses: Vec<BasicPrefix<'static>>,
    governing_toad: Toad,
    verified_indices: BTreeSet<WitnessIndex>,
}

impl WitnessReceiptSet {
    /// Seed a receipt accumulator with the distinct witness receipts already verified on `event`.
    #[must_use]
    pub fn for_event(event: &VerifiedEvent) -> Self {
        Self {
            coordinate: event.coordinate().clone(),
            governing_witnesses: event.governing_witnesses().to_vec(),
            governing_toad: event.governing_toad(),
            verified_indices: event.verified_witness_indices().clone(),
        }
    }

    /// Create an empty receipt accumulator bound to `event`'s coordinate and governing witnesses.
    #[must_use]
    pub fn empty_for_event(event: &VerifiedEvent) -> Self {
        Self {
            coordinate: event.coordinate().clone(),
            governing_witnesses: event.governing_witnesses().to_vec(),
            governing_toad: event.governing_toad(),
            verified_indices: BTreeSet::new(),
        }
    }

    /// Canonical `(aid, sn, event_said)` coordinate this accumulator tracks.
    #[must_use]
    pub const fn coordinate(&self) -> &EventCoordinate {
        &self.coordinate
    }

    /// Merge verified governing witness indices from `receipt`, returning how many new
    /// distinct witnesses were added.
    ///
    /// # Errors
    /// Returns [`VerifyError::Receipt`] with [`ReceiptError::Stale`] if `receipt` names a
    /// different event coordinate.
    pub fn record(&mut self, receipt: &VerifiedReceipt) -> Result<usize, VerifyError> {
        if receipt.coordinate() != &self.coordinate {
            return Err(VerifyError::Receipt(ReceiptError::Stale {
                named_sn: receipt.coordinate().sn().value(),
                accepted_sn: self.coordinate.sn().value(),
            }));
        }
        let governing = self.governing_witnesses.len();
        Ok(receipt
            .witness_indices()
            .iter()
            .filter(|index| {
                usize::try_from(index.value()).is_ok_and(|pos| pos < governing)
                    && self.verified_indices.insert(**index)
            })
            .count())
    }

    /// Count of distinct verified governing witnesses accumulated so far.
    #[must_use]
    pub fn verified_count(&self) -> usize {
        self.verified_indices.len()
    }

    /// Look up the verified governing witness position for `witness_aid`, if recorded.
    #[must_use]
    pub fn witness_index(&self, witness_aid: &BasicPrefix<'_>) -> Option<WitnessIndex> {
        let witnessing = Witnessing::new(&self.governing_witnesses, self.governing_toad);
        let index = witnessing.witness_index(witness_aid)?;
        self.verified_indices.contains(&index).then_some(index)
    }

    /// Distinct verified governing witness prefixes in deterministic index order.
    #[must_use]
    pub fn witness_aids(&self) -> Vec<BasicPrefix<'static>> {
        witness_aids_from_indices(&self.governing_witnesses, &self.verified_indices)
    }

    /// Verify that accumulated distinct witnesses satisfy both the event's governing
    /// TOAD (`keri::Witnessing::accounted_by`) and `min_witnesses`.
    ///
    /// # Errors
    /// Returns [`VerifyError::Receipt`] (`InsufficientReceipts`) if below governing TOAD,
    /// or [`VerifyError::InsufficientWitnessPolicy`] if below `min_witnesses`.
    pub fn verify_quorum(&self, min_witnesses: u32) -> Result<(), VerifyError> {
        let witnessing = Witnessing::new(&self.governing_witnesses, self.governing_toad);
        witnessing
            .accounted_by(self.verified_indices.iter().copied())
            .map_err(VerifyError::Receipt)?;
        match check_witness_thresholds(
            self.verified_indices.len(),
            self.governing_toad.value(),
            min_witnesses,
        ) {
            WitnessThresholdVerdict::Satisfied => Ok(()),
            WitnessThresholdVerdict::BelowGoverningToad { valid, required } => {
                Err(VerifyError::Receipt(ReceiptError::InsufficientReceipts {
                    valid,
                    required,
                }))
            }
            WitnessThresholdVerdict::BelowPolicyMinimum => {
                Err(VerifyError::InsufficientWitnessPolicy)
            }
        }
    }
}

/// Ordered canonical wrapper for deduplicating `BasicPrefix` without allocating qb64 strings.
#[derive(Clone, Debug, Eq, PartialEq)]
struct CanonicalBasicPrefix {
    prefix: BasicPrefix<'static>,
}

impl Ord for CanonicalBasicPrefix {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        let lhs = self.prefix.as_matter();
        let rhs = other.prefix.as_matter();
        lhs.code()
            .as_str()
            .cmp(rhs.code().as_str())
            .then_with(|| lhs.raw().cmp(rhs.raw()))
    }
}

impl PartialOrd for CanonicalBasicPrefix {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Parse one detached receipt frame enforcing frame byte bounds and zero trailing bytes.
pub(crate) fn parse_single_receipt(
    receipt_frame: &[u8],
    policy: VerificationPolicy,
) -> Result<ReceiptMessage<'_>, VerifyError> {
    check_frame_size(policy, receipt_frame)?;
    let (message, rest) =
        ReceiptMessage::parse_with_genus(receipt_frame, policy.frame_limits(), policy.genus())
            .map_err(VerifyError::ReceiptWire)?;
    if !rest.is_empty() {
        return Err(VerifyError::TrailingBytes);
    }
    Ok(message)
}

/// Verify a single standalone detached `rct` frame against `event` and optional endorser KELs.
pub(crate) fn verify_standalone_receipt(
    policy: VerificationPolicy,
    event: &VerifiedEvent,
    receipt_frame: &[u8],
    endorsers: &[&VerifiedKel],
) -> Result<VerifiedReceipt, VerifyError> {
    let message = parse_single_receipt(receipt_frame, policy)?;
    let receipted = event.receipted_event();
    receipted
        .named_by(message.receipt())
        .map_err(VerifyError::Receipt)?;

    let witnessing = event.witnessing();
    let mut budget = SignatureBudget::new(policy.max_signature_verification_count());
    let mut witness_indices = BTreeSet::new();
    let mut non_witness_set = BTreeSet::new();
    let mut transferable_set = BTreeSet::new();

    verify_receipt_wigs(
        &witnessing,
        event.body_bytes(),
        message.wigs(),
        &mut witness_indices,
        &mut budget,
    )?;
    verify_receipt_couples(
        &witnessing,
        event.body_bytes(),
        message.couples(),
        &mut witness_indices,
        &mut non_witness_set,
        &mut budget,
    )?;
    verify_receipt_transferables(
        policy,
        &receipted,
        message.trans_receipts(),
        endorsers,
        &mut transferable_set,
        &mut budget,
    )?;

    let witness_aids = witness_aids_from_indices(event.governing_witnesses(), &witness_indices);
    let non_witness_endorsers = non_witness_set
        .into_iter()
        .map(|entry| entry.prefix)
        .collect();
    let transferable_endorsers = transferable_set.into_iter().collect();

    Ok(VerifiedReceipt {
        coordinate: event.coordinate().clone(),
        witness_indices,
        witness_aids,
        non_witness_endorsers,
        transferable_endorsers,
    })
}

/// Verify all detached `rct` messages attached to one event inside a KEL stream.
///
/// Fails closed on any invalid `-B` wig, invalid `-C` couple, or unverified `-F` group.
/// Returns one indexed witness signature per newly receipted governing witness,
/// for inclusion in `Signed.wigs`: each verified `-B` wig, and each verified
/// `-C` couple of a governing witness expressed at that witness's position.
pub(crate) fn verify_stream_detached_receipts<'a>(
    receipted: &ReceiptedEvent<'_>,
    witnessing: &Witnessing<'_>,
    receipts: &'a [ReceiptMessage<'a>],
    verified_indices: &mut BTreeSet<WitnessIndex>,
    budget: &mut SignatureBudget,
) -> Result<Vec<Siger<'a>>, VerifyError> {
    let mut verified_wigs = Vec::new();
    for message in receipts {
        receipted
            .named_by(message.receipt())
            .map_err(VerifyError::Receipt)?;
        if !message.trans_receipts().is_empty() {
            return Err(VerifyError::Receipt(ReceiptError::EvidenceRequired));
        }
        verify_stream_wigs(
            witnessing,
            receipted.signed_bytes,
            message.wigs(),
            verified_indices,
            &mut verified_wigs,
            budget,
        )?;
        verify_stream_couples(
            witnessing,
            receipted.signed_bytes,
            message.couples(),
            verified_indices,
            &mut verified_wigs,
            budget,
        )?;
    }
    Ok(verified_wigs)
}

/// Collect distinct verified governing witness indices from inline `-B` wigs (matching
/// `keri-rs` batch skip semantics) while skipping redundant crypto for already-verified indices.
pub(crate) fn collect_verified_inline_witnesses(
    witnessing: &Witnessing<'_>,
    body_bytes: &[u8],
    wigs: &[Siger<'_>],
    verified_indices: &mut BTreeSet<WitnessIndex>,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    for wig in wigs {
        if verified_indices
            .iter()
            .any(|index| index.value() == wig.index())
        {
            continue;
        }
        budget.consume(1)?;
        if let Ok(index) = witnessing.receipt(body_bytes, wig) {
            verified_indices.insert(index);
        }
    }
    Ok(())
}

fn verify_stream_wigs<'a>(
    witnessing: &Witnessing<'_>,
    body_bytes: &[u8],
    wigs: &[Siger<'a>],
    verified_indices: &mut BTreeSet<WitnessIndex>,
    verified_wigs: &mut Vec<Siger<'a>>,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    for wig in wigs {
        budget.consume(1)?;
        let index = witnessing
            .receipt(body_bytes, wig)
            .map_err(VerifyError::Receipt)?;
        if verified_indices.insert(index) {
            verified_wigs.push(wig.clone());
        }
    }
    Ok(())
}

/// Verify each `-C` couple, and count a couple of a governing witness at that
/// witness's position exactly as a `-B` wig is counted.
///
/// A couple of any other endorser is verified and counts toward nothing.
fn verify_stream_couples(
    witnessing: &Witnessing<'_>,
    body_bytes: &[u8],
    couples: &[ReceiptCouple<'_>],
    verified_indices: &mut BTreeSet<WitnessIndex>,
    verified_wigs: &mut Vec<Siger<'_>>,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    for couple in couples {
        budget.consume(1)?;
        verify(
            couple.receiptor().as_matter(),
            body_bytes,
            couple.signature(),
        )
        .map_err(VerifyError::CoupleSignature)?;
        let Some(index) = witnessing.witness_index(couple.receiptor()) else {
            continue;
        };
        if verified_indices.insert(index) {
            verified_wigs.push(indexed_witness_signature(index, couple.signature())?);
        }
    }
    Ok(())
}

/// The indexed witness signature a verified couple of the governing witness at
/// `index` stands for.
///
/// The key-state fold counts only indexed witness signatures toward the witness
/// threshold, and re-verifies this one against the witness key at `index`.
/// keripy stores a witness's verified couple the same way
/// (`Kevery.processReceipt`, `eventing.py:4553-4558`).
fn indexed_witness_signature(
    index: WitnessIndex,
    signature: &Cigar<'_>,
) -> Result<Siger<'static>, WitnessCoupleError> {
    let code = *signature.code();
    let algorithm = SignatureAlgorithm::from_signature_code(code)
        .ok_or(WitnessCoupleError::UnindexedSignatureCode { code })?;
    let indexer = IndexerBuilder::new()
        .with_code(
            algorithm
                .indexed_code(IndexMode::CurrentOnly)
                .for_index(index.value()),
        )
        .with_index(index.value())?
        .with_raw(signature.raw().to_vec())?;
    Ok(Siger::new(indexer))
}

fn verify_receipt_wigs(
    witnessing: &Witnessing<'_>,
    body_bytes: &[u8],
    wigs: &[Siger<'_>],
    witness_indices: &mut BTreeSet<WitnessIndex>,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    for wig in wigs {
        budget.consume(1)?;
        let index = witnessing
            .receipt(body_bytes, wig)
            .map_err(VerifyError::Receipt)?;
        witness_indices.insert(index);
    }
    Ok(())
}

fn verify_receipt_couples(
    witnessing: &Witnessing<'_>,
    body_bytes: &[u8],
    couples: &[ReceiptCouple<'_>],
    witness_indices: &mut BTreeSet<WitnessIndex>,
    non_witness_set: &mut BTreeSet<CanonicalBasicPrefix>,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    for couple in couples {
        budget.consume(1)?;
        verify(
            couple.receiptor().as_matter(),
            body_bytes,
            couple.signature(),
        )
        .map_err(VerifyError::CoupleSignature)?;
        if let Some(index) = witnessing.witness_index(couple.receiptor()) {
            witness_indices.insert(index);
        } else {
            non_witness_set.insert(CanonicalBasicPrefix {
                prefix: couple.receiptor().clone().into_static(),
            });
        }
    }
    Ok(())
}

fn verify_receipt_transferables(
    policy: VerificationPolicy,
    receipted: &ReceiptedEvent<'_>,
    trans_receipts: &[TransferableReceipt<'_>],
    endorsers: &[&VerifiedKel],
    transferable_set: &mut BTreeSet<EventCoordinate>,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    for tr in trans_receipts {
        let endorsement = TransferableEndorsement::from(tr);
        let Some(endorser_kel) = find_endorser_kel(endorsers, endorsement.receiptor) else {
            return Err(VerifyError::Receipt(ReceiptError::EvidenceRequired));
        };
        endorser_kel.require_witness_floor(policy)?;
        let Some(recorded) = endorser_kel.event_at(endorsement.sn.value()) else {
            return Err(VerifyError::Receipt(ReceiptError::EvidenceRequired));
        };
        let Some(establishment) = endorser_kel.establishment_at(endorsement.sn.value()) else {
            return Err(VerifyError::Receipt(ReceiptError::EstablishmentMismatch));
        };
        // Conservatively charge the budget for both upstream `endorsed_by` and the
        // explicit `Authority::verify` threshold check so neither pass is unbounded.
        budget.consume(endorsement.sigs.len())?;
        receipted
            .endorsed_by(&endorsement, Some(&establishment))
            .map_err(VerifyError::Receipt)?;
        let authority = establishment_authority(recorded.event())
            .ok_or(VerifyError::Receipt(ReceiptError::EstablishmentMismatch))?;
        budget.consume(endorsement.sigs.len())?;
        authority
            .verify(receipted.signed_bytes, endorsement.sigs)
            .map_err(VerifyError::EndorsementThreshold)?;
        transferable_set.insert(recorded.coordinate().clone());
    }
    Ok(())
}

fn find_endorser_kel<'a>(
    endorsers: &[&'a VerifiedKel],
    receiptor: &Identifier<'_>,
) -> Option<&'a VerifiedKel> {
    endorsers
        .iter()
        .copied()
        .find(|kel| kel.state().prefix() == receiptor)
}

fn witness_aids_from_indices(
    governing_witnesses: &[BasicPrefix<'static>],
    verified_indices: &BTreeSet<WitnessIndex>,
) -> Vec<BasicPrefix<'static>> {
    verified_indices
        .iter()
        .filter_map(|index| usize::try_from(index.value()).ok())
        .filter_map(|pos| governing_witnesses.get(pos))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::vec;
    use alloc::vec::Vec;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{DigestCode, VerKeyCode};
    use cesr::core::matter::error::MatterBuildError;
    use cesr::core::primitives::Number;
    use core::cmp::Ordering;
    use keri::Witnessing;
    use keri_events::{BasicPrefix, Identifier, Said, Toad};

    use super::{CanonicalBasicPrefix, VerifiedReceipt, WitnessReceiptSet};
    use crate::event_coordinate::EventCoordinate;

    fn sample_prefix(byte: u8) -> Result<BasicPrefix<'static>, MatterBuildError> {
        let matter = MatterBuilder::new()
            .with_code(VerKeyCode::Ed25519N)
            .with_raw(alloc::borrow::Cow::Owned(vec![byte; 32]))?
            .build()?;
        Ok(BasicPrefix::from_matter(matter))
    }

    fn sample_said(byte: u8) -> Result<Said<'static>, MatterBuildError> {
        let matter = MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(alloc::borrow::Cow::Owned(vec![byte; 32]))?
            .build()?;
        Ok(Said::from_matter(matter))
    }

    #[test]
    fn canonical_basic_prefix_partial_ord_matches_ord() -> Result<(), MatterBuildError> {
        let low = CanonicalBasicPrefix {
            prefix: sample_prefix(0x01)?,
        };
        let high = CanonicalBasicPrefix {
            prefix: sample_prefix(0x02)?,
        };
        assert_eq!(low.partial_cmp(&high), Some(Ordering::Less));
        assert_eq!(high.partial_cmp(&low), Some(Ordering::Greater));
        assert_eq!(low.partial_cmp(&low), Some(Ordering::Equal));
        Ok(())
    }

    #[test]
    fn witness_receipt_set_ignores_out_of_bounds_witness_index_at_len_boundary()
    -> Result<(), MatterBuildError> {
        let w0 = sample_prefix(0x10)?;
        let w1 = sample_prefix(0x11)?;
        let two_witnesses = [w0.clone(), w1.clone()];
        let idx_one = Witnessing::new(&two_witnesses, Toad::from_wire(1)).witness_index(&w1);
        assert!(idx_one.is_some());

        let said = sample_said(0x20)?;
        let coord = EventCoordinate::from_seal(
            &Identifier::SelfAddressing(said.clone()),
            Number::new(0),
            &said,
        );
        let mut set = WitnessReceiptSet {
            coordinate: coord.clone(),
            governing_witnesses: vec![w0],
            governing_toad: Toad::from_wire(1),
            verified_indices: BTreeSet::new(),
        };
        let mut out_of_bounds = BTreeSet::new();
        if let Some(index) = idx_one {
            out_of_bounds.insert(index);
        }
        let synthetic_receipt = VerifiedReceipt {
            coordinate: coord,
            witness_indices: out_of_bounds,
            witness_aids: Vec::new(),
            non_witness_endorsers: Vec::new(),
            transferable_endorsers: Vec::new(),
        };
        let added = set.record(&synthetic_receipt);
        assert_eq!(added.ok(), Some(0));
        assert_eq!(set.verified_count(), 0);
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{WitnessThresholdVerdict, check_witness_thresholds};

    #[kani::proof]
    fn proof_check_witness_thresholds_soundness_and_precedence() {
        let distinct_verified: usize = kani::any();
        let governing_toad: u32 = kani::any();
        let policy_min_witnesses: u32 = kani::any();

        let verdict =
            check_witness_thresholds(distinct_verified, governing_toad, policy_min_witnesses);
        let verified_u128 = distinct_verified as u128;
        let toad_u128 = governing_toad as u128;
        let policy_u128 = policy_min_witnesses as u128;

        match verdict {
            WitnessThresholdVerdict::Satisfied => {
                assert!(verified_u128 >= toad_u128);
                assert!(verified_u128 >= policy_u128);
                assert!(governing_toad >= policy_min_witnesses);
            }
            WitnessThresholdVerdict::BelowGoverningToad { valid, required } => {
                assert!(verified_u128 < toad_u128);
                assert_eq!(valid, distinct_verified);
                assert_eq!(required, governing_toad);
            }
            WitnessThresholdVerdict::BelowPolicyMinimum => {
                assert!(verified_u128 >= toad_u128);
                assert!(governing_toad < policy_min_witnesses || verified_u128 < policy_u128);
            }
        }
    }

    #[kani::proof]
    fn proof_check_witness_thresholds_monotonicity() {
        let distinct_verified: usize = kani::any();
        let governing_toad: u32 = kani::any();
        let policy_min_witnesses: u32 = kani::any();

        let base =
            check_witness_thresholds(distinct_verified, governing_toad, policy_min_witnesses);
        if base == WitnessThresholdVerdict::Satisfied && distinct_verified < usize::MAX {
            assert_eq!(
                check_witness_thresholds(
                    distinct_verified + 1,
                    governing_toad,
                    policy_min_witnesses
                ),
                WitnessThresholdVerdict::Satisfied
            );
        }
        if base != WitnessThresholdVerdict::Satisfied && policy_min_witnesses < u32::MAX {
            assert_ne!(
                check_witness_thresholds(
                    distinct_verified,
                    governing_toad,
                    policy_min_witnesses + 1
                ),
                WitnessThresholdVerdict::Satisfied
            );
        }
        if matches!(base, WitnessThresholdVerdict::BelowGoverningToad { .. })
            && governing_toad < u32::MAX
        {
            assert_eq!(
                check_witness_thresholds(
                    distinct_verified,
                    governing_toad + 1,
                    policy_min_witnesses
                ),
                WitnessThresholdVerdict::BelowGoverningToad {
                    valid: distinct_verified,
                    required: governing_toad + 1,
                }
            );
        }
        if base == WitnessThresholdVerdict::Satisfied
            && governing_toad < u32::MAX
            && (distinct_verified as u128) == (governing_toad as u128)
        {
            assert_eq!(
                check_witness_thresholds(
                    distinct_verified,
                    governing_toad + 1,
                    policy_min_witnesses
                ),
                WitnessThresholdVerdict::BelowGoverningToad {
                    valid: distinct_verified,
                    required: governing_toad + 1,
                }
            );
        }
    }
}
