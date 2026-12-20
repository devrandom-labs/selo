//! Signed KERI exchange envelope (`exn`) verification and multi-AID delegation-chain
//! resolution for HLD §8.1 `Verifier::verify_signed_message`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cmp::Ordering;
use keri::{DelegationError, KeyState, KeyStateSnapshot, Rejection};
use keri_codec::{Exn, ExnMessage, Message};
use keri_events::{Identifier, KeriEvent, MessageType, Said};

use crate::VerificationPolicy;
use crate::error::VerifyError;
use crate::kel::{
    EventCoordinate, ParsedKelStream, PendingEvent, SignatureBudget, VerifiedKel,
    check_stream_size, cmp_identifier, ensure_no_orphan_receipts, increment_frame_count,
    push_detached_receipt, push_or_coalesce_event, verify_parsed_single_aid,
};

/// Cryptographically authenticated KERI signed message envelope (`exn`).
///
/// # Trust Scope
///
/// `VerifiedEnvelope` proves that the terminal key state reached by the supplied
/// KEL stream signed the exact canonical `exn` body (`body_bytes`) and that no
/// unverified `-L` pathed attachments were present. Because `selo-verify` is
/// stateless, **KEL completeness and freshness** (defending against an attacker
/// replaying a truncated historical KEL before a key rotation with compromised
/// prior keys), exchange timestamp freshness (`datetime`), and embedded SADs
/// (`embeds`) remain caller responsibilities: callers MUST verify that
/// [`Self::signer_snapshot`] (sequence number and last-establishment SAID) is
/// at least as current as their durable or witness-attested key state.
#[derive(Clone, Debug)]
pub struct VerifiedEnvelope {
    exn: Exn<'static>,
    said: Said<'static>,
    body_bytes: Vec<u8>,
    signer_snapshot: KeyStateSnapshot,
    min_verified_toad: u32,
    verified_signature_count: usize,
}

impl VerifiedEnvelope {
    /// Signer autonomic identifier (`i`), proven equal to the verified KEL prefix.
    #[must_use]
    pub const fn signer_aid(&self) -> &Identifier<'static> {
        self.exn.issuer()
    }

    /// Canonical non-malleable SAID (`d`) of the verified exchange envelope.
    #[must_use]
    pub const fn envelope_said(&self) -> &Said<'static> {
        &self.said
    }

    /// Exchange route (`r`).
    #[must_use]
    pub fn route(&self) -> &str {
        self.exn.route()
    }

    /// Creation timestamp (`dt`) declared in the signed envelope.
    #[must_use]
    pub fn datetime(&self) -> &str {
        self.exn.datetime()
    }

    /// Optional receiver identifier (`rp`).
    #[must_use]
    pub const fn reply_to(&self) -> Option<&Identifier<'static>> {
        self.exn.reply_to()
    }

    /// Optional prior exchange message SAID (`p`).
    #[must_use]
    pub const fn prior(&self) -> Option<&Said<'static>> {
        self.exn.prior()
    }

    /// Full parsed, SAID-verified KERI exchange envelope.
    #[must_use]
    pub const fn exn(&self) -> &Exn<'static> {
        &self.exn
    }

    /// Exact canonical JSON bytes signed by the controller authority.
    #[must_use]
    pub fn body_bytes(&self) -> &[u8] {
        &self.body_bytes
    }

    /// Borrowed terminal [`KeyState`] of the signer that authenticated this envelope.
    #[must_use]
    pub fn key_state(&self) -> KeyState<'_> {
        self.signer_snapshot.view()
    }

    /// Owned terminal [`KeyStateSnapshot`] of the signer.
    #[must_use]
    pub const fn signer_snapshot(&self) -> &KeyStateSnapshot {
        &self.signer_snapshot
    }

    /// Minimum verified witness threshold across the signer's KEL.
    #[must_use]
    pub const fn min_verified_toad(&self) -> u32 {
        self.min_verified_toad
    }

    /// Number of distinct verified controller signing key indices authenticating this envelope.
    ///
    /// Deduplicated strictly by controller key index (`u32`), never raw signature count,
    /// honoring the ECDSA P-256 malleability law.
    #[must_use]
    pub const fn verified_signature_count(&self) -> usize {
        self.verified_signature_count
    }
}

/// Ordered canonical identifier key for zero-allocation `BTreeMap` indexing across a
/// multi-AID delegation-chain KEL stream.
#[derive(Clone, Debug, Eq, PartialEq)]
struct CanonicalIdentifier {
    id: Identifier<'static>,
}

impl Ord for CanonicalIdentifier {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_identifier(&self.id, &other.id)
    }
}

impl PartialOrd for CanonicalIdentifier {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Grouped per-AID parsed frames inside a delegator-first KEL stream.
struct GroupedAidStream<'a> {
    aid: CanonicalIdentifier,
    stream_aid: Option<Identifier<'static>>,
    events: Vec<PendingEvent<'a>>,
    receipts: BTreeMap<EventCoordinate, Vec<keri_codec::ReceiptMessage<'a>>>,
    receipt_counts: BTreeMap<EventCoordinate, usize>,
}

/// Verify a single-AID or delegator-first multi-AID KEL stream and authenticate
/// `signed_envelope` against the signer's terminal verified key state (HLD §8.1).
pub(crate) fn verify_signed_message_with_stream(
    policy: VerificationPolicy,
    kel_stream: &[u8],
    signed_envelope: &[u8],
) -> Result<VerifiedEnvelope, VerifyError> {
    let envelope = parse_single_envelope(signed_envelope, policy)?;
    let signer_aid = envelope.exn().issuer().clone().into_static();
    let mut budget = SignatureBudget::new(policy.max_signature_verification_count());
    let signer_kel = verify_kel_chain_for_signer(policy, kel_stream, &signer_aid, &mut budget)?;
    authenticate_parsed_envelope(policy, &signer_kel, &envelope, &mut budget)
}

/// Authenticate `signed_envelope` against an already-verified [`VerifiedKel`], re-checking
/// `policy.min_witness_count()`.
pub(crate) fn verify_signed_message_against_kel(
    policy: VerificationPolicy,
    kel: &VerifiedKel,
    signed_envelope: &[u8],
) -> Result<VerifiedEnvelope, VerifyError> {
    let envelope = parse_single_envelope(signed_envelope, policy)?;
    let mut budget = SignatureBudget::new(policy.max_signature_verification_count());
    authenticate_parsed_envelope(policy, kel, &envelope, &mut budget)
}

fn parse_single_envelope(
    signed_envelope: &[u8],
    policy: VerificationPolicy,
) -> Result<ExnMessage<'_>, VerifyError> {
    let limits = policy.limits();
    let max_bytes = limits
        .frame
        .max_body_bytes
        .saturating_add(limits.frame.max_attachment_bytes);
    if signed_envelope.is_empty() || signed_envelope.len() > max_bytes {
        return Err(VerifyError::FrameSize);
    }
    let (message, rest) =
        ExnMessage::parse(signed_envelope, limits).map_err(VerifyError::EnvelopeWire)?;
    if !rest.is_empty() {
        return Err(VerifyError::TrailingBytes);
    }
    if !message.pathed().is_empty() {
        return Err(VerifyError::UnexpectedPathedAttachment);
    }
    Ok(message)
}

fn authenticate_parsed_envelope(
    policy: VerificationPolicy,
    kel: &VerifiedKel,
    envelope: &ExnMessage<'_>,
    budget: &mut SignatureBudget,
) -> Result<VerifiedEnvelope, VerifyError> {
    if kel.min_verified_toad() < policy.min_witness_count() {
        return Err(VerifyError::InsufficientWitnessPolicy);
    }
    let said = envelope
        .exn()
        .said()
        .ok_or(VerifyError::MissingEnvelopeSaid)?
        .clone()
        .into_static();
    budget.consume(envelope.sigs().len())?;
    let verified = kel
        .state()
        .verify_exn(envelope)
        .map_err(VerifyError::Exchange)?;
    let distinct_indices: BTreeSet<u32> = verified.sigs().iter().map(|sig| sig.index()).collect();

    Ok(VerifiedEnvelope {
        exn: envelope.exn().clone().into_static(),
        said,
        body_bytes: envelope.body().to_vec(),
        signer_snapshot: kel.snapshot().clone(),
        min_verified_toad: kel.min_verified_toad(),
        verified_signature_count: distinct_indices.len(),
    })
}

/// Parse and verify either a single-AID KEL or a bounded delegator-first multi-AID chain,
/// returning the verified KEL of `signer_aid` and rejecting any unreferenced AIDs.
fn verify_kel_chain_for_signer(
    policy: VerificationPolicy,
    kel_stream: &[u8],
    signer_aid: &Identifier<'static>,
    budget: &mut SignatureBudget,
) -> Result<VerifiedKel, VerifyError> {
    let groups = parse_grouped_aid_streams(policy, kel_stream)?;
    let mut verified_map: BTreeMap<CanonicalIdentifier, VerifiedKel> = BTreeMap::new();

    for group in groups {
        ensure_no_orphan_receipts(&group.events, &group.receipts)?;
        let parsed = ParsedKelStream {
            events: group.events,
            receipts: group.receipts,
        };
        let parent_aid = genesis_delegator(&parsed.events).map(|id| CanonicalIdentifier { id });
        let verified_kel = match parent_aid {
            None => verify_parsed_single_aid(policy, &parsed, None, budget)?,
            Some(parent_key) => {
                let delegator_kel = verified_map.get(&parent_key).ok_or(VerifyError::Rejected(
                    Rejection::Delegation(DelegationError::EvidenceRequired),
                ))?;
                verify_parsed_single_aid(policy, &parsed, Some(delegator_kel), budget)?
            }
        };
        verified_map.insert(group.aid, verified_kel);
    }

    let signer_key = CanonicalIdentifier {
        id: signer_aid.clone(),
    };
    if !verified_map.contains_key(&signer_key) {
        if verified_map.len() == 1
            && let Some(only_kel) = verified_map.into_values().next()
        {
            return Ok(only_kel);
        }
        return Err(VerifyError::UnreferencedDelegatorKel);
    }

    ensure_all_kels_in_signer_chain(&verified_map, &signer_key, policy)?;
    verified_map
        .remove(&signer_key)
        .ok_or(VerifyError::UnreferencedDelegatorKel)
}

fn parse_grouped_aid_streams<'a>(
    policy: VerificationPolicy,
    kel_stream: &'a [u8],
) -> Result<Vec<GroupedAidStream<'a>>, VerifyError> {
    check_stream_size(policy, kel_stream)?;
    let mut remaining = kel_stream;
    let mut raw_frames = 0usize;
    let mut total_events = 0usize;
    let mut order: Vec<CanonicalIdentifier> = Vec::new();
    let mut by_aid: BTreeMap<CanonicalIdentifier, GroupedAidStream<'a>> = BTreeMap::new();
    let mut orphan_receipts: Vec<keri_codec::ReceiptMessage<'a>> = Vec::new();

    while !remaining.is_empty() {
        raw_frames = increment_frame_count(raw_frames, policy.max_stream_frame_count())?;
        let (message, rest) =
            Message::parse(remaining, policy.limits()).map_err(VerifyError::Message)?;
        remaining = rest;
        match message {
            Message::Event(ev) => {
                let aid_key = CanonicalIdentifier {
                    id: ev.event().prefix().clone().into_static(),
                };
                if !by_aid.contains_key(&aid_key) {
                    if order.len() > policy.max_delegation_depth_limit() {
                        return Err(VerifyError::DelegationDepthExceeded {
                            limit: policy.max_delegation_depth_limit(),
                        });
                    }
                    order.push(aid_key.clone());
                    by_aid.insert(
                        aid_key.clone(),
                        GroupedAidStream {
                            aid: aid_key.clone(),
                            stream_aid: None,
                            events: Vec::new(),
                            receipts: BTreeMap::new(),
                            receipt_counts: BTreeMap::new(),
                        },
                    );
                }
                if let Some(group) = by_aid.get_mut(&aid_key) {
                    let before = group.events.len();
                    push_or_coalesce_event(policy, &mut group.stream_aid, &mut group.events, &ev)?;
                    if group.events.len() > before {
                        total_events = total_events.saturating_add(1);
                        if total_events > policy.max_stream_event_count() {
                            return Err(VerifyError::EventLimitExceeded {
                                limit: policy.max_stream_event_count(),
                            });
                        }
                    }
                }
            }
            Message::Receipt(rct) => orphan_receipts.push(*rct),
            Message::Tel(tel) => {
                return Err(VerifyError::UnexpectedMessageKind {
                    kind: tel.event().message_type(),
                });
            }
            Message::Exn(_) => {
                return Err(VerifyError::UnexpectedMessageKind {
                    kind: MessageType::Exn,
                });
            }
            Message::Routed(routed) => {
                return Err(VerifyError::UnexpectedMessageKind {
                    kind: routed.routed().kind(),
                });
            }
        }
    }

    for rct in orphan_receipts {
        let aid_key = CanonicalIdentifier {
            id: rct.receipt().prefix().clone().into_static(),
        };
        let Some(group) = by_aid.get_mut(&aid_key) else {
            return Err(VerifyError::OrphanReceipt);
        };
        push_detached_receipt(policy, &mut group.receipts, &mut group.receipt_counts, rct)?;
    }

    let mut ordered = Vec::with_capacity(order.len());
    for key in order {
        if let Some(group) = by_aid.remove(&key) {
            ordered.push(group);
        }
    }
    if ordered.is_empty() {
        return Err(VerifyError::MissingInception);
    }
    Ok(ordered)
}

fn genesis_delegator(events: &[PendingEvent<'_>]) -> Option<Identifier<'static>> {
    match events.first().map(|ev| &ev.event) {
        Some(KeriEvent::DelegatedInception(dip)) => Some(dip.delegator().clone()),
        _ => None,
    }
}

fn ensure_all_kels_in_signer_chain(
    verified_map: &BTreeMap<CanonicalIdentifier, VerifiedKel>,
    signer_key: &CanonicalIdentifier,
    policy: VerificationPolicy,
) -> Result<(), VerifyError> {
    let mut used: BTreeSet<CanonicalIdentifier> = BTreeSet::new();
    let mut cursor = signer_key.clone();
    let mut depth = 0usize;
    loop {
        if !used.insert(cursor.clone()) {
            return Err(VerifyError::UnreferencedDelegatorKel);
        }
        let Some(kel) = verified_map.get(&cursor) else {
            return Err(VerifyError::UnreferencedDelegatorKel);
        };
        let Some(parent) = kel.state().delegator() else {
            break;
        };
        depth = depth.saturating_add(1);
        if depth > policy.max_delegation_depth_limit() {
            return Err(VerifyError::DelegationDepthExceeded {
                limit: policy.max_delegation_depth_limit(),
            });
        }
        cursor = CanonicalIdentifier {
            id: parent.clone().into_static(),
        };
    }
    if used.len() != verified_map.len() {
        return Err(VerifyError::UnreferencedDelegatorKel);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::DigestCode;
    use cesr::core::matter::error::MatterBuildError;
    use core::cmp::Ordering;
    use keri_events::{Identifier, Said};

    use super::CanonicalIdentifier;

    fn sample_id(byte: u8) -> Result<Identifier<'static>, MatterBuildError> {
        let matter = MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(alloc::borrow::Cow::Owned(vec![byte; 32]))?
            .build()?;
        Ok(Identifier::SelfAddressing(Said::from_matter(matter)))
    }

    #[test]
    fn canonical_identifier_partial_ord_matches_ord() -> Result<(), MatterBuildError> {
        let low = CanonicalIdentifier {
            id: sample_id(0x01)?,
        };
        let high = CanonicalIdentifier {
            id: sample_id(0x02)?,
        };
        assert_eq!(low.partial_cmp(&high), Some(Ordering::Less));
        assert_eq!(high.partial_cmp(&low), Some(Ordering::Greater));
        assert_eq!(low.partial_cmp(&low), Some(Ordering::Equal));
        Ok(())
    }
}
