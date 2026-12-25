//! Canonical, non-malleable identity of one KERI event.

use cesr::core::matter::code::CesrCode;
use cesr::core::primitives::Number;
use core::cmp::Ordering;
use keri_events::{Identifier, KeriEvent, Receipt, Said};

/// Canonical non-malleable KERI event identity `(aid, sn, event_said)`.
///
/// Used as the sole key for event coalescence, receipt binding, and delegation anchor
/// references (never raw signature bytes, honoring the ECDSA P-256 malleability law).
#[derive(Clone, Debug, Eq)]
pub struct EventCoordinate {
    aid: Identifier<'static>,
    sn: Number,
    said: Said<'static>,
}

impl PartialEq for EventCoordinate {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl EventCoordinate {
    /// Extract the canonical coordinate of a parsed KERI event.
    #[must_use]
    pub fn from_event(event: &KeriEvent<'_>) -> Self {
        Self {
            aid: event.prefix().clone().into_static(),
            sn: event.sn(),
            said: event.said().clone().into_static(),
        }
    }

    /// Extract the canonical target coordinate named by a receipt body.
    #[must_use]
    pub fn from_receipt(receipt: &Receipt<'_>) -> Self {
        Self {
            aid: receipt.prefix().clone().into_static(),
            sn: receipt.sn(),
            said: receipt.said().clone().into_static(),
        }
    }

    /// The coordinate a seal of event `said` at `sn` of `aid` names.
    ///
    /// Nothing is checked: the coordinate is only as true as whoever states it.
    #[must_use]
    pub fn from_seal(aid: &Identifier<'_>, sn: Number, said: &Said<'_>) -> Self {
        Self {
            aid: aid.clone().into_static(),
            sn,
            said: said.clone().into_static(),
        }
    }

    /// Identifier prefix (`i`).
    #[must_use]
    pub const fn aid(&self) -> &Identifier<'static> {
        &self.aid
    }

    /// Sequence number (`s`).
    #[must_use]
    pub const fn sn(&self) -> Number {
        self.sn
    }

    /// Canonical event SAID (`d`).
    #[must_use]
    pub const fn said(&self) -> &Said<'static> {
        &self.said
    }
}

impl Ord for EventCoordinate {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_identifier(&self.aid, &other.aid)
            .then_with(|| self.sn.value().cmp(&other.sn.value()))
            .then_with(|| cmp_said(&self.said, &other.said))
    }
}

impl PartialOrd for EventCoordinate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Zero-allocation deterministic comparison for KERI identifiers, consistent with `Eq`.
pub(crate) fn cmp_identifier(lhs: &Identifier<'_>, rhs: &Identifier<'_>) -> Ordering {
    match (lhs, rhs) {
        (Identifier::Basic(a), Identifier::Basic(b)) => a
            .as_matter()
            .code()
            .as_str()
            .cmp(b.as_matter().code().as_str())
            .then_with(|| a.as_matter().raw().cmp(b.as_matter().raw())),
        (Identifier::SelfAddressing(a), Identifier::SelfAddressing(b)) => cmp_said(a, b),
        (Identifier::Basic(_), Identifier::SelfAddressing(_)) => Ordering::Less,
        (Identifier::SelfAddressing(_), Identifier::Basic(_)) => Ordering::Greater,
    }
}

/// Zero-allocation deterministic comparison for SAIDs, consistent with `Eq`.
pub(crate) fn cmp_said(lhs: &Said<'_>, rhs: &Said<'_>) -> Ordering {
    lhs.as_matter()
        .code()
        .as_str()
        .cmp(rhs.as_matter().code().as_str())
        .then_with(|| lhs.as_matter().raw().cmp(rhs.as_matter().raw()))
}
