//! Cumulative bound on cryptographic signature verifications per verifier call.

use crate::error::VerifyError;

/// Cumulative cryptographic verification budget exceeded during verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SignatureBudgetExceeded {
    pub(crate) limit: usize,
}

impl From<SignatureBudgetExceeded> for VerifyError {
    fn from(err: SignatureBudgetExceeded) -> Self {
        Self::SignatureVerificationLimitExceeded { limit: err.limit }
    }
}

/// Cumulative cryptographic verification budget enforced per verification call.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SignatureBudget {
    remaining: usize,
    limit: usize,
}

impl SignatureBudget {
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            remaining: limit,
            limit,
        }
    }

    pub(crate) const fn consume(&mut self, count: usize) -> Result<(), SignatureBudgetExceeded> {
        let Some(next) = self.remaining.checked_sub(count) else {
            return Err(SignatureBudgetExceeded { limit: self.limit });
        };
        self.remaining = next;
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{SignatureBudget, SignatureBudgetExceeded};

    #[kani::proof]
    fn proof_signature_budget_conservation_and_atomicity() {
        let limit: usize = kani::any();
        let first: usize = kani::any();
        let second: usize = kani::any();

        let mut budget = SignatureBudget::new(limit);
        let first_res = budget.consume(first);
        if first <= limit {
            assert_eq!(first_res, Ok(()));
            assert_eq!(budget.remaining, limit - first);

            let before_second = budget.remaining;
            let second_res = budget.consume(second);
            if first
                .checked_add(second)
                .is_some_and(|total| total <= limit)
            {
                assert_eq!(second_res, Ok(()));
                assert_eq!(budget.remaining, limit - first - second);
            } else {
                assert_eq!(second_res, Err(SignatureBudgetExceeded { limit }));
                assert_eq!(budget.remaining, before_second);
            }
        } else {
            assert_eq!(first_res, Err(SignatureBudgetExceeded { limit }));
            assert_eq!(budget.remaining, limit);
        }
    }
}
