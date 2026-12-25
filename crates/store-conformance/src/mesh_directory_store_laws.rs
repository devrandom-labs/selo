//! The laws of a mesh directory store: verified key event logs persist with their weighted
//! thresholds and pooled receipts, newer logs overwrite older logs of the same subject,
//! terminal device revocations clear matching pending tombstones, and pending tombstones
//! promote atomically only when the device's verified log proves the cutting controller is its
//! true delegator.
//!
//! A law returns an error when an operation settles as another outcome than the one it
//! requires, and panics, showing both values, when an operation completes with another
//! value than the one it requires.

use std::collections::{BTreeMap, BTreeSet};

use selo_actors::{
    KelPersistOutcome, LoadDirectoryState, LoadedDirectoryState, MeshDirectoryStore,
    PendingDeviceTombstone, PersistedVerifiedKel, PersistedWeight, PutPendingTombstone,
    PutTerminalRevocation, PutVerifiedKel, TerminalDeviceRevocation,
};
use selo_bombay::device_principal;
use selo_core::{
    ControllerAid, DeviceNodeAid, KeyAlgorithm, SecretSeed, SequenceNo, SoftwareKeyPair,
};

use crate::samples::{controller, device, event_said, frame};
use crate::settlement::{ConformanceError, completed};

const ALICE: u8 = 1;
const BOB: u8 = 2;
const ATTACKER: u8 = 9;

fn sample_verkey_qb64(seed_byte: u8) -> Result<String, ConformanceError> {
    let mut raw = [seed_byte; 32];
    let seed = SecretSeed::from_bytes(&mut raw).map_err(|err| ConformanceError::OtherRefusal {
        reason: format!("sample seed failed: {err:?}"),
    })?;
    let pair = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed).map_err(|err| {
        ConformanceError::OtherRefusal {
            reason: format!("sample keypair failed: {err:?}"),
        }
    })?;
    Ok(pair.verifying_key().to_qb64())
}

fn simple_kel_record(
    subject: ControllerAid,
    sn: u128,
    key_seed: u8,
    delegator: Option<ControllerAid>,
) -> Result<PersistedVerifiedKel, ConformanceError> {
    Ok(PersistedVerifiedKel {
        subject,
        sn: SequenceNo::new(sn),
        verifying_keys_qb64: vec![sample_verkey_qb64(key_seed)?],
        simple_threshold: Some(1),
        weighted_threshold: None,
        delegator,
        frames: vec![frame(key_seed)?],
        event_saids: vec![event_said(key_seed)?],
        pooled_receipts: vec![frame(key_seed.wrapping_add(0x40))?],
    })
}

fn device_as_controller(target: &DeviceNodeAid) -> Result<ControllerAid, ConformanceError> {
    Ok(ControllerAid::parse(&target.to_qb64())?)
}

/// Law 1: An empty directory store loads no KELs, no terminal revocations, and no pending
/// tombstones.
///
/// # Errors
/// Returns [`ConformanceError`] if loading fails or remains uncertain.
///
/// # Panics
/// Panics if the fresh directory holds any record.
pub async fn empty_directory_loads_no_kels_revocations_or_tombstones<Store: MeshDirectoryStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let loaded = completed(store, LoadDirectoryState).await?;
    assert_eq!(loaded, LoadedDirectoryState::default());
    Ok(())
}

/// Law 2: Verified KELs persist and reload intact, preserving `PersistedWeight` weighted
/// threshold clauses, `pooled_receipts`, and [`PersistedVerifiedKel::key_authority`]
/// reconstruction.
///
/// # Errors
/// Returns [`ConformanceError`] if persisting or loading fails.
///
/// # Panics
/// Panics if any persisted field or reconstructed [`selo_bombay::ResolvedKeyAuthority`] differs.
pub async fn verified_kel_persists_and_reloads_with_weighted_threshold_and_receipts<
    Store: MeshDirectoryStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let alice = controller(ALICE)?;
    let bob = controller(BOB)?;
    let weighted_record = PersistedVerifiedKel {
        subject: alice.clone(),
        sn: SequenceNo::new(2),
        verifying_keys_qb64: vec![
            sample_verkey_qb64(0x11)?,
            sample_verkey_qb64(0x12)?,
            sample_verkey_qb64(0x13)?,
        ],
        simple_threshold: None,
        weighted_threshold: Some(vec![vec![
            PersistedWeight {
                numerator: 1,
                denominator: 2,
            },
            PersistedWeight {
                numerator: 1,
                denominator: 2,
            },
            PersistedWeight {
                numerator: 1,
                denominator: 2,
            },
        ]]),
        delegator: None,
        frames: vec![frame(0xA0)?, frame(0xA1)?, frame(0xA2)?],
        event_saids: vec![event_said(10)?, event_said(11)?, event_said(12)?],
        pooled_receipts: vec![frame(0xB0)?, frame(0xB1)?],
    };
    let single_key_record = simple_kel_record(bob.clone(), 1, 0x14, None)?;
    let expected_bob_authority =
        single_key_record
            .key_authority()
            .ok_or_else(|| ConformanceError::OtherRefusal {
                reason: "Simple(1) KEL record must build a valid ResolvedKeyAuthority".to_owned(),
            })?;

    assert_eq!(
        completed(
            store,
            PutVerifiedKel {
                record: weighted_record.clone(),
            },
        )
        .await?,
        KelPersistOutcome::Stored
    );
    assert_eq!(
        completed(
            store,
            PutVerifiedKel {
                record: single_key_record.clone(),
            },
        )
        .await?,
        KelPersistOutcome::Stored
    );

    let loaded = completed(store, LoadDirectoryState).await?;
    assert_eq!(
        loaded.kels,
        BTreeMap::from([
            (alice.clone(), weighted_record),
            (bob.clone(), single_key_record)
        ])
    );
    assert!(loaded.revoked_devices.is_empty());
    assert!(loaded.pending_tombstones.is_empty());

    let reloaded_alice = loaded
        .kels
        .get(&alice)
        .ok_or_else(|| ConformanceError::OtherRefusal {
            reason: "reloaded directory missing weighted controller".to_owned(),
        })?;
    assert_eq!(reloaded_alice.key_authority(), None);

    let reloaded_bob_authority = loaded
        .kels
        .get(&bob)
        .and_then(PersistedVerifiedKel::key_authority)
        .ok_or_else(|| ConformanceError::OtherRefusal {
            reason: "reloaded Simple(1) record failed key_authority()".to_owned(),
        })?;
    assert_eq!(reloaded_bob_authority, expected_bob_authority);
    Ok(())
}

/// Law 3: Persisting a newer verified KEL for one subject replaces its prior record without
/// disturbing other subjects' KELs.
///
/// # Errors
/// Returns [`ConformanceError`] if persisting or loading fails.
///
/// # Panics
/// Panics if the updated subject retains old state or if the other subject changes.
pub async fn newer_verified_kel_overwrites_subject_without_disturbing_other_subjects<
    Store: MeshDirectoryStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let alice = controller(ALICE)?;
    let bob = controller(BOB)?;
    let alice_initial = simple_kel_record(alice.clone(), 0, 0x21, None)?;
    let bob_initial = simple_kel_record(bob.clone(), 0, 0x31, None)?;
    let mut alice_rotated = simple_kel_record(alice.clone(), 1, 0x22, None)?;
    alice_rotated.frames = vec![frame(0x21)?, frame(0x22)?];
    alice_rotated.event_saids = vec![event_said(0x21)?, event_said(0x22)?];

    assert_eq!(
        completed(
            store,
            PutVerifiedKel {
                record: alice_initial,
            },
        )
        .await?,
        KelPersistOutcome::Stored
    );
    assert_eq!(
        completed(
            store,
            PutVerifiedKel {
                record: bob_initial.clone(),
            },
        )
        .await?,
        KelPersistOutcome::Stored
    );
    assert_eq!(
        completed(
            store,
            PutVerifiedKel {
                record: alice_rotated.clone(),
            },
        )
        .await?,
        KelPersistOutcome::Stored
    );

    let loaded = completed(store, LoadDirectoryState).await?;
    assert_eq!(
        loaded.kels,
        BTreeMap::from([(alice, alice_rotated), (bob, bob_initial)])
    );
    Ok(())
}

/// Law 4: Persisting a [`TerminalDeviceRevocation`] records the revocation under the device's
/// mesh [`bombay::ports::identity::PrincipalAid`] and clears any matching `(controller, device)`
/// [`PendingDeviceTombstone`] while leaving unrelated tombstones intact.
///
/// # Errors
/// Returns [`ConformanceError`] if persisting or loading fails.
///
/// # Panics
/// Panics if the terminal revocation is missing or the matching pending tombstone remains.
pub async fn terminal_revocation_persists_and_clears_matching_pending_tombstone<
    Store: MeshDirectoryStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let alice = controller(ALICE)?;
    let bob = controller(BOB)?;
    let cut_phone = device(10)?;
    let other_laptop = device(11)?;

    let matching_tombstone = PendingDeviceTombstone {
        controller: alice.clone(),
        device: cut_phone.clone(),
    };
    let unrelated_tombstone = PendingDeviceTombstone {
        controller: bob.clone(),
        device: other_laptop,
    };

    completed(
        store,
        PutPendingTombstone {
            tombstone: matching_tombstone.clone(),
        },
    )
    .await?;
    completed(
        store,
        PutPendingTombstone {
            tombstone: unrelated_tombstone.clone(),
        },
    )
    .await?;

    let revocation = TerminalDeviceRevocation {
        device: cut_phone.clone(),
        controller: alice,
    };
    completed(
        store,
        PutTerminalRevocation {
            revocation: revocation.clone(),
        },
    )
    .await?;
    completed(
        store,
        PutTerminalRevocation {
            revocation: revocation.clone(),
        },
    )
    .await?;

    // Replaying the SAME controller's pending tombstone after terminal revocation is a settled
    // no-op (`revoked.controller == tombstone.controller`), whereas a DIFFERENT controller's
    // pending tombstone for `cut_phone` is recorded distinctly.
    completed(
        store,
        PutPendingTombstone {
            tombstone: matching_tombstone,
        },
    )
    .await?;
    let cross_controller_tombstone = PendingDeviceTombstone {
        controller: bob,
        device: cut_phone.clone(),
    };
    completed(
        store,
        PutPendingTombstone {
            tombstone: cross_controller_tombstone.clone(),
        },
    )
    .await?;

    let phone_principal =
        device_principal(&cut_phone).map_err(|err| ConformanceError::OtherRefusal {
            reason: format!("device principal failed: {err:?}"),
        })?;
    let loaded = completed(store, LoadDirectoryState).await?;
    assert_eq!(
        loaded.revoked_devices,
        BTreeMap::from([(phone_principal, revocation)])
    );
    assert_eq!(
        loaded.pending_tombstones,
        BTreeSet::from([unrelated_tombstone, cross_controller_tombstone])
    );
    Ok(())
}

/// Law 5: When a controller previously recorded a [`PendingDeviceTombstone`] for an unseen
/// device and that device's verified KEL later arrives proving `delegator == Some(controller)`,
/// [`PutVerifiedKel`] atomically promotes the tombstone to a [`TerminalDeviceRevocation`] and
/// returns [`KelPersistOutcome::StoredAndPromotedRevocation`].
///
/// # Errors
/// Returns [`ConformanceError`] if persisting or loading fails.
///
/// # Panics
/// Panics if the tombstone is not promoted atomically into `revoked_devices`.
pub async fn pending_tombstone_promotes_atomically_when_matching_delegated_kel_arrives<
    Store: MeshDirectoryStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let real_owner = controller(ALICE)?;
    let delegated_phone = device(20)?;
    let tombstone = PendingDeviceTombstone {
        controller: real_owner.clone(),
        device: delegated_phone.clone(),
    };

    completed(
        store,
        PutPendingTombstone {
            tombstone: tombstone.clone(),
        },
    )
    .await?;

    let before_kel = completed(store, LoadDirectoryState).await?;
    assert!(before_kel.revoked_devices.is_empty());
    assert_eq!(before_kel.pending_tombstones, BTreeSet::from([tombstone]));

    let phone_subject = device_as_controller(&delegated_phone)?;
    let phone_kel = simple_kel_record(phone_subject.clone(), 0, 0x41, Some(real_owner.clone()))?;
    let outcome = completed(
        store,
        PutVerifiedKel {
            record: phone_kel.clone(),
        },
    )
    .await?;
    assert_eq!(outcome, KelPersistOutcome::StoredAndPromotedRevocation);

    let phone_principal =
        device_principal(&delegated_phone).map_err(|err| ConformanceError::OtherRefusal {
            reason: format!("device principal failed: {err:?}"),
        })?;
    let after_kel = completed(store, LoadDirectoryState).await?;
    assert_eq!(after_kel.kels, BTreeMap::from([(phone_subject, phone_kel)]));
    assert!(after_kel.pending_tombstones.is_empty());
    assert_eq!(
        after_kel.revoked_devices,
        BTreeMap::from([(
            phone_principal,
            TerminalDeviceRevocation {
                device: delegated_phone,
                controller: real_owner,
            }
        )])
    );
    Ok(())
}

/// Law 6: Cross-controller safety — a [`PendingDeviceTombstone`] filed by `attacker != delegator`
/// never promotes or revokes the device when the device's verified KEL arrives proving
/// `delegator == Some(real_owner)`.
///
/// # Errors
/// Returns [`ConformanceError`] if persisting or loading fails.
///
/// # Panics
/// Panics if the unrelated controller's tombstone revokes the victim's device.
pub async fn pending_tombstone_from_unrelated_controller_never_revokes_device_on_kel_arrival<
    Store: MeshDirectoryStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let real_owner = controller(ALICE)?;
    let attacker = controller(ATTACKER)?;
    let victim_phone = device(30)?;

    let attacker_tombstone = PendingDeviceTombstone {
        controller: attacker,
        device: victim_phone.clone(),
    };
    completed(
        store,
        PutPendingTombstone {
            tombstone: attacker_tombstone.clone(),
        },
    )
    .await?;

    let phone_subject = device_as_controller(&victim_phone)?;
    let phone_kel = simple_kel_record(phone_subject.clone(), 0, 0x51, Some(real_owner))?;
    let outcome = completed(
        store,
        PutVerifiedKel {
            record: phone_kel.clone(),
        },
    )
    .await?;
    assert_eq!(outcome, KelPersistOutcome::Stored);

    let loaded = completed(store, LoadDirectoryState).await?;
    assert_eq!(loaded.kels, BTreeMap::from([(phone_subject, phone_kel)]));
    assert!(loaded.revoked_devices.is_empty());
    assert_eq!(
        loaded.pending_tombstones,
        BTreeSet::from([attacker_tombstone])
    );
    Ok(())
}
