//! The verified key event logs and device withdrawals a mesh node keeps across restarts.
//!
//! A controller may withdraw a device whose log the node has not seen. That withdrawal is
//! kept as a pending tombstone and takes effect only if the device's log later names the same
//! controller as its delegator, so no controller can withdraw another's device.

mod in_memory;

use std::collections::{BTreeMap, BTreeSet};

use bombay::actors::external::Service;
use bombay::behavior::{Never, OwnedItem};
use bombay::ports::identity::PrincipalAid;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::VerKeyCode;
use keri_events::{SigningThreshold, VerifyingKey, Weight, WeightedThreshold};
use selo_bombay::{ResolvedKeyAuthority, controller_mesh_principal};
use selo_core::{
    CesrFrame, ControllerAid, DeviceNodeAid, EventSaid, RoleIdentifierError, SequenceNo,
};
use serde::{Deserialize, Serialize};

pub use self::in_memory::{
    InMemoryMeshDirectoryStore, InMemoryMeshDirectoryTable, MeshDirectoryTableCall,
};
use crate::store_fault::StoreFault;
use crate::witness_quorum::{PersistedKelHistory, ResolvedWitnessKel};

/// The verified log is not a transferable controller's, so no directory record can name it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the verified key event log is not of a transferable controller")]
pub struct NonControllerKelSubject(#[source] RoleIdentifierError);

/// Rational key weight (`numerator / denominator`) inside a persisted weighted threshold clause.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedWeight {
    /// Rational weight numerator.
    pub numerator: u64,
    /// Non-zero rational weight denominator.
    pub denominator: u64,
}

/// Compact, pre-verified key authority and pooled receipts persisted per transferable AID.
///
/// Deliberately omits `verified_at` on disk (`Item #4`) so periodic witness refreshes never
/// trigger full-KEL `SyncAll` disk rewrites when history has not changed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedVerifiedKel {
    /// Subject controller or delegated device AID.
    pub subject: ControllerAid,
    /// Accepted prefix tip sequence number.
    pub sn: SequenceNo,
    /// Active verifying keys in canonical qb64 form.
    pub verifying_keys_qb64: Vec<String>,
    /// Serialized simple signing threshold (`Some(1)` for single-key `Simple(1)`).
    pub simple_threshold: Option<u64>,
    /// Serialized weighted signing threshold clauses (`PersistedWeight` per key),
    /// preserved across disk reloads whenever the controller uses `SigningThreshold::Weighted`.
    #[serde(default)]
    pub weighted_threshold: Option<Vec<Vec<PersistedWeight>>>,
    /// Immediate delegator AID when `subject` is a delegated `dip` identifier.
    pub delegator: Option<ControllerAid>,
    /// Interleaved event + verified pooled receipt frames of the accepted prefix (`R3-H1`).
    pub frames: Vec<CesrFrame>,
    /// Ordered event SAIDs `0..=sn` for [`crate::reconcile_kel_history`] (`R4-H1`).
    pub event_saids: Vec<EventSaid>,
    /// Pooled detached witness receipts for seeding subsequent resolutions (`R3-H1`).
    pub pooled_receipts: Vec<CesrFrame>,
}

impl PersistedVerifiedKel {
    /// Extract a durable [`PersistedVerifiedKel`] from a quorum-verified [`ResolvedWitnessKel`].
    ///
    /// # Errors
    /// Returns [`NonControllerKelSubject`] if the KEL prefix is not a transferable controller AID.
    pub fn from_resolved(resolved: &ResolvedWitnessKel) -> Result<Self, NonControllerKelSubject> {
        let view = resolved.verified.state();
        let subject = ControllerAid::new(view.prefix().clone().into_static())
            .map_err(NonControllerKelSubject)?;
        let delegator = view
            .delegator()
            .and_then(|parent| ControllerAid::new(parent.clone().into_static()).ok());
        let verifying_keys_qb64 = view
            .keys()
            .iter()
            .map(|vk| vk.as_matter().to_qb64())
            .collect();
        let (simple_threshold, weighted_threshold) = match view.threshold() {
            SigningThreshold::Simple(threshold) => (Some(*threshold), None),
            SigningThreshold::Weighted(weighted) => {
                let clauses = weighted
                    .clauses()
                    .map(|clause| {
                        clause
                            .iter()
                            .map(|weight| PersistedWeight {
                                numerator: weight.numerator(),
                                denominator: weight.denominator().get(),
                            })
                            .collect()
                    })
                    .collect();
                (None, Some(clauses))
            }
        };
        let event_saids = resolved
            .verified
            .events()
            .iter()
            .map(|ev| EventSaid::new(ev.coordinate().said().clone()))
            .collect();
        Ok(Self {
            subject,
            sn: SequenceNo::new(view.sn().value()),
            verifying_keys_qb64,
            simple_threshold,
            weighted_threshold,
            delegator,
            frames: resolved.frames.clone(),
            event_saids,
            pooled_receipts: resolved.pooled_receipts.clone(),
        })
    }

    /// Build a [`PersistedKelHistory`] view for [`crate::reconcile_kel_history`].
    #[must_use]
    pub fn history(&self) -> PersistedKelHistory {
        PersistedKelHistory {
            frames: self.frames.clone(),
            event_saids: self.event_saids.clone(),
        }
    }

    /// Reconstruct validated [`ResolvedKeyAuthority`] from the stored compact verifying keys.
    #[must_use]
    pub fn key_authority(&self) -> Option<ResolvedKeyAuthority> {
        let threshold = if let Some(simple) = self.simple_threshold {
            SigningThreshold::Simple(simple)
        } else if let Some(clauses) = &self.weighted_threshold {
            let nested: Option<Vec<Vec<Weight>>> = clauses
                .iter()
                .map(|clause| {
                    clause
                        .iter()
                        .map(|weight| Weight::new(weight.numerator, weight.denominator).ok())
                        .collect()
                })
                .collect();
            SigningThreshold::Weighted(WeightedThreshold::from_nested(nested?).ok()?)
        } else {
            return None;
        };
        let mut keys = Vec::with_capacity(self.verifying_keys_qb64.len());
        for qb64 in &self.verifying_keys_qb64 {
            let matter = MatterBuilder::new()
                .from_qualified_base64(qb64.as_bytes())
                .ok()?;
            let narrowed = matter.narrow::<VerKeyCode>().ok()?;
            keys.push(VerifyingKey::from_matter(narrowed.into_static()));
        }
        ResolvedKeyAuthority::new(keys, threshold).ok()
    }
}

/// Terminal revocation record persisted once a true delegator cuts its delegated device.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TerminalDeviceRevocation {
    /// Revoked delegated device AID.
    pub device: DeviceNodeAid,
    /// True delegator controller AID proven from `device`'s KEL (`R2-H3`).
    pub controller: ControllerAid,
}

/// Scoped pending cut tombstone stored when a controller cuts an unknown device (`R2-H3`).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct PendingDeviceTombstone {
    /// Controller that published the `/end/role/cut`.
    pub controller: ControllerAid,
    /// Target device AID; promoted to terminal revocation ONLY if its KEL proves `delegator == controller`.
    pub device: DeviceNodeAid,
}

/// Complete durable contents loaded from a [`MeshDirectoryStore`] at startup.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LoadedDirectoryState {
    /// Verified persisted KEL records indexed by [`ControllerAid`].
    pub kels: BTreeMap<ControllerAid, PersistedVerifiedKel>,
    /// Terminal device revocations indexed by [`PrincipalAid`].
    pub revoked_devices: BTreeMap<PrincipalAid, TerminalDeviceRevocation>,
    /// Pending cross-controller-safe cut tombstones waiting for device KEL arrival.
    pub pending_tombstones: BTreeSet<PendingDeviceTombstone>,
}

/// Outcome of persisting a verified KEL record in a [`MeshDirectoryStore`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KelPersistOutcome {
    /// KEL was persisted with no matching pending cut tombstone.
    Stored,
    /// KEL was persisted AND a matching `(delegator, device)` pending tombstone was
    /// atomically promoted into a terminal revocation (`R2-H3`).
    StoredAndPromotedRevocation,
}

/// Convert a [`ControllerAid`] to its [`PrincipalAid`] key.
#[must_use]
pub fn principal_of_controller(aid: &ControllerAid) -> Option<PrincipalAid> {
    controller_mesh_principal(aid).ok()
}

/// Read everything the directory holds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LoadDirectoryState;

impl OwnedItem for LoadDirectoryState {
    type Accepted = LoadedDirectoryState;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Keep a verified log in place of any earlier one of the same subject.
///
/// If the log names as delegator the controller of a pending tombstone for its subject, the
/// tombstone becomes a terminal revocation in the same step.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PutVerifiedKel {
    /// The log to keep.
    pub record: PersistedVerifiedKel,
}

impl OwnedItem for PutVerifiedKel {
    type Accepted = KelPersistOutcome;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Keep a device's terminal revocation, and drop the pending tombstone it settles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PutTerminalRevocation {
    /// The revocation to keep.
    pub revocation: TerminalDeviceRevocation,
}

impl OwnedItem for PutTerminalRevocation {
    type Accepted = ();
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Keep a withdrawal of a device whose log is not known yet. It revokes nothing by itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PutPendingTombstone {
    /// The withdrawal to keep.
    pub tombstone: PendingDeviceTombstone,
}

impl OwnedItem for PutPendingTombstone {
    type Accepted = ();
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// A backend of a mesh node's directory.
///
/// A completed operation is durable. A rejected one changed nothing. An uncertain one may
/// have taken effect, and repeating it is safe: every write is idempotent.
pub trait MeshDirectoryStore:
    Service<LoadDirectoryState, StoreFault>
    + Service<PutVerifiedKel, StoreFault>
    + Service<PutTerminalRevocation, StoreFault>
    + Service<PutPendingTombstone, StoreFault>
{
}

impl<Backend> MeshDirectoryStore for Backend where
    Backend: Service<LoadDirectoryState, StoreFault>
        + Service<PutVerifiedKel, StoreFault>
        + Service<PutTerminalRevocation, StoreFault>
        + Service<PutPendingTombstone, StoreFault>
{
}
