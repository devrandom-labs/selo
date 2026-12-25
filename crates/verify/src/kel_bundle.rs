//! Key event logs presented together, each verified against its delegator's log from the same
//! bundle, under one signature verification budget.

use alloc::vec::Vec;

use keri::{AnchoredDelegation, Rejection, StructuralError, VerifiedDelegation};
use keri_events::Identifier;

use crate::VerificationPolicy;
use crate::delegation_chain::anchor_of;
use crate::envelope::genesis_delegator;
use crate::error::VerifyError;
use crate::event_coordinate::cmp_identifier;
use crate::kel::{VerifiedKel, verify_parsed_single_aid};
use crate::kel_stream::{ParsedKelStream, parse_single_aid_stream};
use crate::signature_budget::SignatureBudget;

/// Why a bundle of key event logs was refused.
#[derive(Debug)]
pub(crate) enum KelBundleError {
    /// A log failed verification.
    Kel(VerifyError),
    /// A delegated log's delegator is not in the bundle.
    MissingDelegatorAnchor { delegate: Identifier<'static> },
}

impl From<VerifyError> for KelBundleError {
    fn from(source: VerifyError) -> Self {
        Self::Kel(source)
    }
}

struct BundledKel {
    kel: VerifiedKel,
    delegation_depth: usize,
}

/// A parsed delegated log waiting for its delegator's log to be verified.
struct PendingDelegate<'a> {
    parsed: ParsedKelStream<'a>,
    delegate: Identifier<'static>,
    delegator: Identifier<'static>,
}

/// Verified key event logs, one per identifier, and the delegations between them.
pub(crate) struct KelBundle {
    /// Sorted by [`cmp_identifier`].
    logs: Vec<BundledKel>,
    delegations: Vec<VerifiedDelegation>,
}

impl KelBundle {
    /// Hold one log already verified against whatever delegator it has.
    pub(crate) fn single(kel: VerifiedKel) -> Self {
        Self {
            logs: alloc::vec![BundledKel {
                kel,
                delegation_depth: 0,
            }],
            delegations: Vec::new(),
        }
    }

    /// Verify `streams`, given in any order.
    ///
    /// Undelegated logs come first. Each pass then verifies the delegated logs whose
    /// delegator is already verified, so the number of passes is at most the policy's
    /// delegation depth.
    pub(crate) fn verify(
        policy: VerificationPolicy,
        streams: &[&[u8]],
        budget: &mut SignatureBudget,
    ) -> Result<Self, KelBundleError> {
        let mut bundle = Self {
            logs: Vec::with_capacity(streams.len()),
            delegations: Vec::new(),
        };
        let mut pending = Vec::new();
        for stream in streams {
            let parsed = parse_single_aid_stream(policy, stream)?;
            match pending_delegate(parsed) {
                Genesis::Delegated(delegate) => pending.push(delegate),
                Genesis::Undelegated(parsed) => {
                    let kel = verify_parsed_single_aid(policy, &parsed, None, budget)?;
                    bundle.insert(kel, 0)?;
                }
            }
        }
        while !pending.is_empty() {
            let before = pending.len();
            pending = bundle.verify_ready_delegates(policy, pending, budget)?;
            if pending.len() == before {
                return Err(unanchored(&pending));
            }
        }
        Ok(bundle)
    }

    /// Verify every delegate in `pending` whose delegator is in the bundle; return the rest.
    fn verify_ready_delegates<'a>(
        &mut self,
        policy: VerificationPolicy,
        pending: Vec<PendingDelegate<'a>>,
        budget: &mut SignatureBudget,
    ) -> Result<Vec<PendingDelegate<'a>>, KelBundleError> {
        let mut waiting = Vec::new();
        for delegate in pending {
            let Some(delegator) = self.entry(&delegate.delegator) else {
                waiting.push(delegate);
                continue;
            };
            let limit = policy.max_delegation_depth_limit();
            let depth = delegator
                .delegation_depth
                .checked_add(1)
                .filter(|depth| *depth <= limit)
                .ok_or(VerifyError::DelegationDepthExceeded { limit })?;
            let kel =
                verify_parsed_single_aid(policy, &delegate.parsed, Some(&delegator.kel), budget)?;
            let link = delegation_link(&kel, &delegator.kel)?;
            self.delegations.push(link);
            self.insert(kel, depth)?;
        }
        Ok(waiting)
    }

    fn position(&self, aid: &Identifier<'_>) -> Result<usize, usize> {
        self.logs
            .binary_search_by(|entry| cmp_identifier(entry.kel.state().prefix(), aid))
    }

    fn entry(&self, aid: &Identifier<'_>) -> Option<&BundledKel> {
        self.position(aid)
            .ok()
            .and_then(|position| self.logs.get(position))
    }

    fn insert(&mut self, kel: VerifiedKel, delegation_depth: usize) -> Result<(), VerifyError> {
        let position = match self.position(kel.state().prefix()) {
            // Two logs of one identifier could disagree, and nothing here says which holds.
            Ok(_occupied) => {
                return Err(VerifyError::Rejected(Rejection::Structural(
                    StructuralError::DuplicateInception,
                )));
            }
            Err(vacant) => vacant,
        };
        self.logs.insert(
            position,
            BundledKel {
                kel,
                delegation_depth,
            },
        );
        Ok(())
    }

    /// The verified log of `aid`.
    pub(crate) fn kel(&self, aid: &Identifier<'_>) -> Option<&VerifiedKel> {
        self.entry(aid).map(|entry| &entry.kel)
    }

    /// Every verified log.
    pub(crate) fn logs(&self) -> impl Iterator<Item = &VerifiedKel> {
        self.logs.iter().map(|entry| &entry.kel)
    }

    /// Every verified single-hop delegation in the bundle.
    pub(crate) fn delegations(&self) -> &[VerifiedDelegation] {
        &self.delegations
    }
}

enum Genesis<'a> {
    Undelegated(ParsedKelStream<'a>),
    Delegated(PendingDelegate<'a>),
}

fn pending_delegate(parsed: ParsedKelStream<'_>) -> Genesis<'_> {
    let delegate = parsed
        .events
        .first()
        .map(|genesis| genesis.coordinate.aid().clone());
    match delegate.zip(genesis_delegator(&parsed.events)) {
        Some((delegate, delegator)) => Genesis::Delegated(PendingDelegate {
            parsed,
            delegate,
            delegator,
        }),
        None => Genesis::Undelegated(parsed),
    }
}

/// Name the delegate at the top of an unresolved chain: the one whose delegator is not itself
/// waiting. In a cycle there is none, and any member will do.
fn unanchored(pending: &[PendingDelegate<'_>]) -> KelBundleError {
    pending
        .iter()
        .find(|candidate| {
            pending
                .iter()
                .all(|other| other.delegate != candidate.delegator)
        })
        .or_else(|| pending.first())
        .map_or(
            KelBundleError::Kel(VerifyError::MissingInception),
            |delegate| KelBundleError::MissingDelegatorAnchor {
                delegate: delegate.delegate.clone(),
            },
        )
}

fn delegation_link(
    delegate: &VerifiedKel,
    delegator: &VerifiedKel,
) -> Result<VerifiedDelegation, VerifyError> {
    let anchor = anchor_of(delegate, delegator)?;
    let delegator_state = delegator.state();
    VerifiedDelegation::from_anchored(
        &delegate.state(),
        &AnchoredDelegation {
            delegator: &delegator_state,
            delegating_event: anchor.event(),
        },
    )
    .map_err(|source| VerifyError::Rejected(Rejection::Delegation(source)))
}
