//! Durable Fjall (`PersistMode::SyncAll`) store for verified mesh KEL records, pooled
//! witness receipts (`R3-H1`), terminal device revocations (`R2-M1`), and scoped pending
//! cross-controller cut tombstones (`R2-H3`).

use std::collections::{BTreeMap, BTreeSet};

use bombay::ports::identity::PrincipalAid;
use fjall::{PersistMode, Readable, SingleWriterTxDatabase, SingleWriterTxKeyspace};
use keri_events::{SigningThreshold, VerifyingKey, Weight, WeightedThreshold};
use mnesis_store::SerdeFormat;
use selo_actors::{Cbor, PersistedKelHistory, ResolvedWitnessKel};
use selo_bombay::{ResolvedKeyAuthority, controller_mesh_principal, device_principal};
use selo_core::{CesrFrame, ControllerAid, DeviceNodeAid, EventSaid, SequenceNo};
use serde::{Deserialize, Serialize};
use tokio::task::spawn_blocking;

use crate::side_tables::SideTableFault;

const KEL_PREFIX: &[u8] = b"kel:";
const REVOKED_PREFIX: &[u8] = b"rev:";
const PENDING_CUT_PREFIX: &[u8] = b"pcut:";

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
    /// Ordered event SAIDs `0..=sn` for [`selo_actors::reconcile_kel_history`] (`R4-H1`).
    pub event_saids: Vec<EventSaid>,
    /// Pooled detached witness receipts for seeding subsequent resolutions (`R3-H1`).
    pub pooled_receipts: Vec<CesrFrame>,
}

impl PersistedVerifiedKel {
    /// Extract a durable [`PersistedVerifiedKel`] from a quorum-verified [`ResolvedWitnessKel`].
    ///
    /// # Errors
    /// Returns [`SideTableFault::Record`] if the KEL prefix is not a transferable controller AID.
    pub fn from_resolved(resolved: &ResolvedWitnessKel) -> Result<Self, SideTableFault> {
        let view = resolved.verified.state();
        let subject = ControllerAid::new(view.prefix().clone().into_static()).map_err(|_err| {
            SideTableFault::Record(selo_actors::CborFault::Decode(
                ciborium::de::Error::Semantic(None, "non-transferable KEL subject".to_owned()),
            ))
        })?;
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

    /// Build a [`PersistedKelHistory`] view for [`selo_actors::reconcile_kel_history`].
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
            let matter = cesr::core::matter::builder::MatterBuilder::new()
                .from_qualified_base64(qb64.as_bytes())
                .ok()?;
            let narrowed = matter
                .narrow::<cesr::core::matter::code::VerKeyCode>()
                .ok()?;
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

/// Complete durable contents loaded from [`FjallMeshDirectoryStore`] at startup.
#[derive(Clone, Debug, Default)]
pub struct LoadedDirectoryState {
    /// Verified persisted KEL records indexed by [`ControllerAid`].
    pub kels: BTreeMap<ControllerAid, PersistedVerifiedKel>,
    /// Terminal device revocations indexed by [`PrincipalAid`].
    pub revoked_devices: BTreeMap<PrincipalAid, TerminalDeviceRevocation>,
    /// Pending cross-controller-safe cut tombstones waiting for device KEL arrival.
    pub pending_tombstones: BTreeSet<PendingDeviceTombstone>,
}

/// Outcome of persisting a verified KEL record in [`FjallMeshDirectoryStore`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KelPersistOutcome {
    /// KEL was persisted with no matching pending cut tombstone.
    Stored,
    /// KEL was persisted AND a matching `(delegator, device)` pending tombstone was
    /// atomically promoted into a terminal revocation (`R2-H3`).
    StoredAndPromotedRevocation,
}

/// Durable Fjall store (`PersistMode::SyncAll`) backing [`crate::mesh_directory::MeshDirectoryActor`].
#[derive(Clone)]
pub struct FjallMeshDirectoryStore {
    database: SingleWriterTxDatabase,
    keyspace: SingleWriterTxKeyspace,
}

impl FjallMeshDirectoryStore {
    pub(crate) const fn new(
        database: SingleWriterTxDatabase,
        keyspace: SingleWriterTxKeyspace,
    ) -> Self {
        Self { database, keyspace }
    }

    /// Load every persisted verified KEL, terminal revocation, and pending tombstone at startup.
    ///
    /// # Errors
    /// Returns [`SideTableFault`] if Fjall reading or CBOR decoding fails.
    pub async fn load_all(&self) -> Result<LoadedDirectoryState, SideTableFault> {
        let store = self.clone();
        spawn_blocking(move || store.load_all_sync()).await?
    }

    fn load_all_sync(&self) -> Result<LoadedDirectoryState, SideTableFault> {
        let tx = self.database.read_tx();
        let mut loaded = LoadedDirectoryState::default();

        for guard in tx.prefix(&self.keyspace, KEL_PREFIX) {
            let (_key, raw) = guard.into_inner()?;
            let record: PersistedVerifiedKel =
                Cbor.deserialize(&raw).map_err(SideTableFault::Record)?;
            loaded.kels.insert(record.subject.clone(), record);
        }
        for guard in tx.prefix(&self.keyspace, REVOKED_PREFIX) {
            let (_key, raw) = guard.into_inner()?;
            let record: TerminalDeviceRevocation =
                Cbor.deserialize(&raw).map_err(SideTableFault::Record)?;
            if let Ok(principal) = device_principal(&record.device) {
                loaded.revoked_devices.insert(principal, record);
            }
        }
        for guard in tx.prefix(&self.keyspace, PENDING_CUT_PREFIX) {
            let (_key, raw) = guard.into_inner()?;
            let tombstone: PendingDeviceTombstone =
                Cbor.deserialize(&raw).map_err(SideTableFault::Record)?;
            loaded.pending_tombstones.insert(tombstone);
        }
        Ok(loaded)
    }

    /// Persist `record` durably (`PersistMode::SyncAll`), atomically promoting any matching
    /// `(delegator, device)` pending cut tombstone in the same transaction (`R2-H3`).
    ///
    /// # Errors
    /// Returns [`SideTableFault`] if CBOR encoding or Fjall commit fails.
    pub async fn put_verified_kel(
        &self,
        record: PersistedVerifiedKel,
    ) -> Result<KelPersistOutcome, SideTableFault> {
        let store = self.clone();
        spawn_blocking(move || store.put_verified_kel_sync(&record)).await?
    }

    fn put_verified_kel_sync(
        &self,
        record: &PersistedVerifiedKel,
    ) -> Result<KelPersistOutcome, SideTableFault> {
        let encoded = Cbor.serialize(record).map_err(SideTableFault::Record)?;
        let kel_key = kel_key(&record.subject);
        let mut tx = self
            .database
            .write_tx()
            .durability(Some(PersistMode::SyncAll));
        tx.insert(&self.keyspace, kel_key, encoded);

        let mut promoted = false;
        if let Some(delegator) = &record.delegator
            && let Ok(device) = DeviceNodeAid::parse(&record.subject.to_qb64())
        {
            let pcut_key = pending_cut_key(delegator, &device);
            if tx.get(&self.keyspace, &pcut_key)?.is_some() {
                tx.remove(&self.keyspace, pcut_key);
                let revocation = TerminalDeviceRevocation {
                    device: device.clone(),
                    controller: delegator.clone(),
                };
                let rev_bytes = Cbor
                    .serialize(&revocation)
                    .map_err(SideTableFault::Record)?;
                tx.insert(&self.keyspace, revoked_key(&device), rev_bytes);
                promoted = true;
            }
        }
        tx.commit()?;
        Ok(if promoted {
            KelPersistOutcome::StoredAndPromotedRevocation
        } else {
            KelPersistOutcome::Stored
        })
    }

    /// Persist a terminal device revocation (`PersistMode::SyncAll`) once `device`'s KEL has
    /// proven `delegator == controller` (`R2-H3`, `R2-M1`, Low #1).
    ///
    /// # Errors
    /// Returns [`SideTableFault`] if CBOR encoding or Fjall commit fails.
    pub async fn put_terminal_revocation(
        &self,
        revocation: TerminalDeviceRevocation,
    ) -> Result<(), SideTableFault> {
        let store = self.clone();
        spawn_blocking(move || store.put_terminal_revocation_sync(&revocation)).await?
    }

    fn put_terminal_revocation_sync(
        &self,
        revocation: &TerminalDeviceRevocation,
    ) -> Result<(), SideTableFault> {
        let encoded = Cbor.serialize(revocation).map_err(SideTableFault::Record)?;
        let pcut_key = pending_cut_key(&revocation.controller, &revocation.device);
        let mut tx = self
            .database
            .write_tx()
            .durability(Some(PersistMode::SyncAll));
        tx.remove(&self.keyspace, pcut_key);
        tx.insert(&self.keyspace, revoked_key(&revocation.device), encoded);
        tx.commit()?;
        Ok(())
    }

    /// Persist a scoped pending cut tombstone `(controller, device)` when `device`'s KEL is
    /// not yet known (`R2-H3`). Never revokes an unverified device on its own.
    ///
    /// # Errors
    /// Returns [`SideTableFault`] if CBOR encoding or Fjall commit fails.
    pub async fn put_pending_tombstone(
        &self,
        tombstone: PendingDeviceTombstone,
    ) -> Result<(), SideTableFault> {
        let store = self.clone();
        spawn_blocking(move || store.put_pending_tombstone_sync(&tombstone)).await?
    }

    fn put_pending_tombstone_sync(
        &self,
        tombstone: &PendingDeviceTombstone,
    ) -> Result<(), SideTableFault> {
        let encoded = Cbor.serialize(tombstone).map_err(SideTableFault::Record)?;
        let key = pending_cut_key(&tombstone.controller, &tombstone.device);
        let mut tx = self
            .database
            .write_tx()
            .durability(Some(PersistMode::SyncAll));
        tx.insert(&self.keyspace, key, encoded);
        tx.commit()?;
        Ok(())
    }
}

/// Convert a [`ControllerAid`] to its [`PrincipalAid`] key.
#[must_use]
pub fn principal_of_controller(aid: &ControllerAid) -> Option<PrincipalAid> {
    controller_mesh_principal(aid).ok()
}

fn kel_key(subject: &ControllerAid) -> Vec<u8> {
    let mut key = Vec::with_capacity(KEL_PREFIX.len() + subject.to_qb64().len());
    key.extend_from_slice(KEL_PREFIX);
    key.extend_from_slice(subject.to_qb64().as_bytes());
    key
}

fn revoked_key(device: &DeviceNodeAid) -> Vec<u8> {
    let mut key = Vec::with_capacity(REVOKED_PREFIX.len() + device.to_qb64().len());
    key.extend_from_slice(REVOKED_PREFIX);
    key.extend_from_slice(device.to_qb64().as_bytes());
    key
}

fn pending_cut_key(controller: &ControllerAid, device: &DeviceNodeAid) -> Vec<u8> {
    let c = controller.to_qb64();
    let d = device.to_qb64();
    let mut key = Vec::with_capacity(PENDING_CUT_PREFIX.len() + c.len() + 1 + d.len());
    key.extend_from_slice(PENDING_CUT_PREFIX);
    key.extend_from_slice(c.as_bytes());
    key.push(0u8);
    key.extend_from_slice(d.as_bytes());
    key
}
