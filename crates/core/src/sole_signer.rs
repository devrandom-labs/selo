//! Signing-threshold reach of a single controller key position.

use keri_events::{SigningThreshold, ThresholdBitmask, ThresholdBitmaskError, ThresholdVerdict};

/// Judge whether the one signer at key `position` meets `threshold`.
///
/// # Errors
/// Returns [`ThresholdBitmaskError::IndexOutOfRange`] when `position` is beyond the
/// 128 positions a [`ThresholdBitmask`] addresses; that is an addressing failure,
/// never an unsatisfied threshold.
pub(crate) fn sole_signer_verdict(
    threshold: &SigningThreshold,
    position: u32,
) -> Result<ThresholdVerdict, ThresholdBitmaskError> {
    ThresholdBitmask::from_indices([position]).map(|signers| threshold.judge(signers))
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use keri_events::{
        SigningThreshold, ThresholdBitmask, ThresholdBitmaskError, ThresholdVerdict, Weight,
        WeightedThreshold,
    };

    use super::sole_signer_verdict;

    fn weighted(clauses: vec::Vec<vec::Vec<Weight>>) -> SigningThreshold {
        match WeightedThreshold::from_nested(clauses) {
            Ok(threshold) => SigningThreshold::Weighted(threshold),
            Err(_) => SigningThreshold::Simple(u64::MAX),
        }
    }

    fn half() -> Weight {
        Weight::new(1, 2).unwrap_or(Weight::ONE)
    }

    #[test]
    fn simple_threshold_of_one_is_met_by_any_addressable_position() {
        let threshold = SigningThreshold::Simple(1);
        assert_eq!(
            sole_signer_verdict(&threshold, 0),
            Ok(ThresholdVerdict::Satisfied)
        );
        assert_eq!(
            sole_signer_verdict(&threshold, ThresholdBitmask::CAPACITY - 1),
            Ok(ThresholdVerdict::Satisfied)
        );
    }

    #[test]
    fn simple_threshold_above_one_is_not_met_by_one_signer() {
        assert_eq!(
            sole_signer_verdict(&SigningThreshold::Simple(2), 0),
            Ok(ThresholdVerdict::Unsatisfied)
        );
    }

    #[test]
    fn position_at_bitmask_capacity_is_a_typed_addressing_error_not_a_verdict() {
        assert_eq!(
            sole_signer_verdict(&SigningThreshold::Simple(1), ThresholdBitmask::CAPACITY),
            Err(ThresholdBitmaskError::IndexOutOfRange {
                index: ThresholdBitmask::CAPACITY
            })
        );
        assert_eq!(
            sole_signer_verdict(&SigningThreshold::Simple(1), u32::MAX),
            Err(ThresholdBitmaskError::IndexOutOfRange { index: u32::MAX })
        );
    }

    #[test]
    fn weighted_threshold_is_judged_by_the_exact_weight_at_the_position() {
        let full_then_half = weighted(vec![vec![Weight::ONE, half()]]);
        assert_eq!(
            sole_signer_verdict(&full_then_half, 0),
            Ok(ThresholdVerdict::Satisfied)
        );
        assert_eq!(
            sole_signer_verdict(&full_then_half, 1),
            Ok(ThresholdVerdict::Unsatisfied)
        );

        let two_halves = weighted(vec![vec![half(), half()]]);
        assert_eq!(
            sole_signer_verdict(&two_halves, 0),
            Ok(ThresholdVerdict::Unsatisfied)
        );
    }
}
