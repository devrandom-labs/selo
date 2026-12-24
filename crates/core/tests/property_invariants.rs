//! Property-based invariants (`proptest`) for `selo-core`:
//! - `RotationLedger` arbitrary transition sequences (no overwrite/skip, no promotion before KEL commit,
//!   idempotent replay, exact rollback on abandonment).
//! - End-to-end `ControllerLedger` + `SoftwareCustody` + `selo-verify` state machine with crashes,
//!   rehydration, retries, abandonments, interactions, and algorithm agility.
//! - P-256 low-$S$ normalization across random seeds and payloads.

use cesr::crypto::verify;
use p256::ecdsa::Signature as P256Signature;
use proptest::prelude::*;
use selo_core::{
    AbandonReceipt, ControllerLedger, CustodyError, InceptionConfig, KelCommitProof, KeyAlgorithm,
    PendingRotation, PrepareOutcome, PromotionReceipt, PromotionTicket, RotationCommandId,
    RotationLedger, RotationPhase, RotationPlan, RotationTransitionError, SecretSeed, SequenceNo,
    Signer, SoftwareCustody, SoftwareKeyPair, abandon_rotation, finalize_rotation, incept,
    interact, prepare_rotation,
};
use selo_verify::{VerificationPolicy, Verifier};

#[derive(Clone, Copy, Debug)]
enum LedgerOp {
    Prepare {
        cmd_tag: u8,
        sn_delta: i8,
    },
    Finalize {
        cmd_tag: u8,
        sn_delta: i8,
        committed: bool,
    },
    Abandon {
        cmd_tag: u8,
        committed: bool,
    },
    RecordInteraction {
        sn_delta: i8,
    },
}

#[derive(Clone, Copy, Debug)]
enum EndToEndOp {
    Prepare { cmd_tag: u8, algo_p256: bool },
    CommitPendingToKel,
    Finalize { cmd_tag: u8 },
    Abandon { cmd_tag: u8 },
    InteractAndCommit,
    CrashAndRehydrate,
    CrashCustodyPostSignBeforePersist { cmd_tag: u8, algo_p256: bool },
}

fn cmd_id(tag: u8) -> Result<RotationCommandId, RotationTransitionError> {
    let mut bytes = [0u8; 16];
    bytes[0] = tag.max(1);
    bytes[15] = tag.wrapping_add(0x41).max(1);
    RotationCommandId::new(bytes)
}

fn seed_from_raw(mut raw: [u8; 32]) -> Result<SecretSeed, CustodyError> {
    if raw == [0u8; 32] {
        raw[0] = 1;
    }
    SecretSeed::from_bytes(&mut raw)
}

fn arb_ledger_op() -> impl Strategy<Value = LedgerOp> {
    prop_oneof![
        (1u8..=8, -1i8..=2).prop_map(|(cmd_tag, sn_delta)| LedgerOp::Prepare { cmd_tag, sn_delta }),
        (1u8..=8, -1i8..=2, any::<bool>()).prop_map(|(cmd_tag, sn_delta, committed)| {
            LedgerOp::Finalize {
                cmd_tag,
                sn_delta,
                committed,
            }
        }),
        (1u8..=8, any::<bool>())
            .prop_map(|(cmd_tag, committed)| LedgerOp::Abandon { cmd_tag, committed }),
        (-1i8..=2).prop_map(|sn_delta| LedgerOp::RecordInteraction { sn_delta }),
    ]
}

fn arb_e2e_op() -> impl Strategy<Value = EndToEndOp> {
    prop_oneof![
        (1u8..=12, any::<bool>())
            .prop_map(|(cmd_tag, algo_p256)| EndToEndOp::Prepare { cmd_tag, algo_p256 }),
        Just(EndToEndOp::CommitPendingToKel),
        (1u8..=12).prop_map(|cmd_tag| EndToEndOp::Finalize { cmd_tag }),
        (1u8..=12).prop_map(|cmd_tag| EndToEndOp::Abandon { cmd_tag }),
        Just(EndToEndOp::InteractAndCommit),
        Just(EndToEndOp::CrashAndRehydrate),
        (1u8..=12, any::<bool>()).prop_map(|(cmd_tag, algo_p256)| {
            EndToEndOp::CrashCustodyPostSignBeforePersist { cmd_tag, algo_p256 }
        }),
    ]
}

const fn apply_delta(base: u128, delta: i8) -> u128 {
    if delta >= 0 {
        base.saturating_add(delta.unsigned_abs() as u128)
    } else {
        base.saturating_sub(delta.unsigned_abs() as u128)
    }
}

fn step_ledger_op(ledger: &mut RotationLedger, op: LedgerOp) -> Result<(), TestCaseError> {
    let before = *ledger;
    match op {
        LedgerOp::Prepare { cmd_tag, sn_delta } => {
            let Ok(cmd) = cmd_id(cmd_tag) else {
                return Err(TestCaseError::fail("non-zero cmd"));
            };
            let req_sn = SequenceNo::new(apply_delta(before.committed_sn().value(), sn_delta));
            let res = ledger.prepare(cmd, req_sn);
            prop_assert_eq!(ledger.active_generation(), before.active_generation());
            prop_assert_eq!(ledger.committed_sn(), before.committed_sn());
            if let RotationPhase::Prepared {
                command_id,
                next_sn,
                ..
            } = before.phase()
            {
                if cmd == command_id && req_sn == next_sn {
                    prop_assert_eq!(res, Ok(PrepareOutcome::IdempotentReplay));
                } else {
                    prop_assert_eq!(res, Err(RotationTransitionError::PendingRotationConflict));
                }
                prop_assert_eq!(*ledger, before);
            }
        }
        LedgerOp::Finalize {
            cmd_tag,
            sn_delta,
            committed,
        } => {
            let Ok(cmd) = cmd_id(cmd_tag) else {
                return Err(TestCaseError::fail("non-zero cmd"));
            };
            let proof = if committed {
                KelCommitProof::Committed
            } else {
                KelCommitProof::NotCommitted
            };
            let kel_sn = SequenceNo::new(apply_delta(before.committed_sn().value(), sn_delta));
            let res = ledger.finalize(cmd, kel_sn, proof);
            if !committed {
                prop_assert!(res.is_err());
                prop_assert_eq!(*ledger, before);
            }
            match res {
                Ok(PromotionReceipt::Promoted) => {
                    prop_assert_eq!(ledger.active_generation(), before.active_generation() + 1);
                    prop_assert_eq!(
                        ledger.committed_sn().value(),
                        before.committed_sn().value() + 1
                    );
                    let is_idle = matches!(ledger.phase(), RotationPhase::Idle { .. });
                    prop_assert!(is_idle);
                }
                Ok(PromotionReceipt::AlreadyPromoted) | Err(_) => {
                    prop_assert_eq!(*ledger, before);
                }
            }
        }
        LedgerOp::Abandon { cmd_tag, committed } => {
            let Ok(cmd) = cmd_id(cmd_tag) else {
                return Err(TestCaseError::fail("non-zero cmd"));
            };
            let proof = if committed {
                KelCommitProof::Committed
            } else {
                KelCommitProof::NotCommitted
            };
            let res = ledger.abandon(cmd, proof);
            prop_assert_eq!(ledger.active_generation(), before.active_generation());
            prop_assert_eq!(ledger.committed_sn(), before.committed_sn());
            if committed
                && let RotationPhase::Prepared { command_id, .. } = before.phase()
                && cmd == command_id
            {
                prop_assert_eq!(res, Err(RotationTransitionError::AlreadyCommittedInKel));
                prop_assert_eq!(*ledger, before);
            }
        }
        LedgerOp::RecordInteraction { sn_delta } => {
            let next_sn = SequenceNo::new(apply_delta(before.committed_sn().value(), sn_delta));
            let res = ledger.record_verified_interaction(next_sn);
            prop_assert_eq!(ledger.active_generation(), before.active_generation());
            if matches!(before.phase(), RotationPhase::Prepared { .. }) {
                prop_assert_eq!(res, Err(RotationTransitionError::PendingRotationConflict));
                prop_assert_eq!(*ledger, before);
            }
        }
    }
    Ok(())
}

struct E2eHarness {
    verifier: Verifier,
    seed_raw: [u8; 32],
    custody: SoftwareCustody,
    ctrl: ControllerLedger,
    stream: Vec<u8>,
    kel: selo_verify::VerifiedKel,
}

fn crash_and_rehydrate(harness: &mut E2eHarness) -> Result<(), TestCaseError> {
    let cp = harness.custody.checkpoint();
    let pending_copy = match harness.ctrl.pending_rotation() {
        Some(p) => {
            let Ok(json) = serde_json::to_string(p) else {
                return Err(TestCaseError::fail("serialize pending"));
            };
            let Ok(reloaded) = serde_json::from_str::<PendingRotation>(&json) else {
                return Err(TestCaseError::fail("deserialize pending"));
            };
            Some(reloaded)
        }
        None => None,
    };
    let Ok(seed) = seed_from_raw(harness.seed_raw) else {
        return Err(TestCaseError::fail("seed"));
    };
    let Ok(resumed) = SoftwareCustody::resume(seed, &cp) else {
        return Err(TestCaseError::fail("resume"));
    };
    let Ok(rehyd) = ControllerLedger::rehydrate(
        &harness.kel,
        pending_copy,
        harness.ctrl.last_promoted().cloned(),
    ) else {
        return Err(TestCaseError::fail("rehydrate"));
    };
    harness.custody = resumed;
    harness.ctrl = rehyd;
    Ok(())
}

fn commit_pending_to_kel(harness: &mut E2eHarness) -> Result<(), TestCaseError> {
    if let Some(pending) = harness.ctrl.pending_rotation().cloned()
        && harness.kel.state().sn().value() + 1 == pending.next_sn().value()
    {
        let mut next_stream = harness.stream.clone();
        next_stream.extend_from_slice(pending.rotation_frame().as_bytes());
        let Ok(verified) = harness.verifier.verify_kel_stream(&next_stream) else {
            return Err(TestCaseError::fail("pending rot must verify"));
        };
        harness.kel = verified;
        harness.stream = next_stream;
    }
    Ok(())
}

fn step_e2e_op(harness: &mut E2eHarness, op: EndToEndOp) -> Result<(), TestCaseError> {
    match op {
        EndToEndOp::Prepare { cmd_tag, algo_p256 } => {
            let Ok(cmd) = cmd_id(cmd_tag) else {
                return Err(TestCaseError::fail("cmd"));
            };
            let algo = if algo_p256 {
                KeyAlgorithm::Secp256r1
            } else {
                KeyAlgorithm::Ed25519
            };
            let plan = RotationPlan::new(cmd, algo);
            let gen_before = harness.custody.active_generation();
            let _ = prepare_rotation(&mut harness.ctrl, &mut harness.custody, &harness.kel, &plan);
            prop_assert_eq!(harness.custody.active_generation(), gen_before);
        }
        EndToEndOp::CommitPendingToKel => commit_pending_to_kel(harness)?,
        EndToEndOp::Finalize { cmd_tag } => {
            let Ok(cmd) = cmd_id(cmd_tag) else {
                return Err(TestCaseError::fail("cmd"));
            };
            if let Ok(fin) =
                finalize_rotation(&mut harness.ctrl, &mut harness.custody, &harness.kel, cmd)
            {
                prop_assert_eq!(harness.custody.active_generation(), fin.active_generation);
                prop_assert_eq!(harness.ctrl.active_generation(), fin.active_generation);
                prop_assert_eq!(harness.ctrl.pending_rotation(), None);
            }
        }
        EndToEndOp::Abandon { cmd_tag } => {
            let Ok(cmd) = cmd_id(cmd_tag) else {
                return Err(TestCaseError::fail("cmd"));
            };
            if let Ok(AbandonReceipt::Abandoned | AbandonReceipt::AlreadyAbandoned) =
                abandon_rotation(&mut harness.ctrl, &mut harness.custody, &harness.kel, cmd)
            {
                prop_assert_eq!(harness.ctrl.pending_rotation(), None);
            }
        }
        EndToEndOp::InteractAndCommit => {
            if let Ok(ixn) = interact(
                &mut harness.ctrl,
                &harness.custody,
                &harness.kel,
                Vec::new(),
            ) {
                let mut next_stream = harness.stream.clone();
                next_stream.extend_from_slice(ixn.interaction_frame.as_bytes());
                let Ok(verified) = harness.verifier.verify_kel_stream(&next_stream) else {
                    return Err(TestCaseError::fail("ixn must verify"));
                };
                harness.kel = verified;
                harness.stream = next_stream;
                let observed = harness.ctrl.observe_kel(&harness.kel);
                prop_assert!(observed.is_ok());
            }
        }
        EndToEndOp::CrashAndRehydrate => crash_and_rehydrate(harness)?,
        EndToEndOp::CrashCustodyPostSignBeforePersist { cmd_tag, algo_p256 } => {
            if harness.ctrl.pending_rotation().is_none() {
                let Ok(cmd) = cmd_id(cmd_tag) else {
                    return Err(TestCaseError::fail("cmd"));
                };
                let algo = if algo_p256 {
                    KeyAlgorithm::Secp256r1
                } else {
                    KeyAlgorithm::Ed25519
                };
                let plan = RotationPlan::new(cmd, algo);
                let mut transient_ctrl = harness.ctrl.clone();
                let _ = prepare_rotation(
                    &mut transient_ctrl,
                    &mut harness.custody,
                    &harness.kel,
                    &plan,
                );
            }
        }
    }
    if harness.ctrl.pending_rotation().is_none()
        && harness.ctrl.committed_sn().value() == harness.kel.state().sn().value()
    {
        let Ok(active_vk) = harness.custody.current_verifying_key() else {
            return Err(TestCaseError::fail("active vk"));
        };
        prop_assert_eq!(&active_vk, &harness.kel.state().keys()[0]);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    #[cfg_attr(miri, ignore)]
    fn rotation_ledger_state_machine_preserves_all_two_phase_invariants(
        ops in prop::collection::vec(arb_ledger_op(), 1..40)
    ) {
        let mut ledger = RotationLedger::at_inception();
        for op in ops {
            step_ledger_op(&mut ledger, op)?;
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn p256_software_signer_always_produces_low_s_verifiable_signatures(
        seed_bytes in any::<[u8; 32]>(),
        payload in prop::collection::vec(any::<u8>(), 0..256),
        index in 0u32..128,
        use_ondex in any::<bool>(),
    ) {
        let Ok(seed) = seed_from_raw(seed_bytes) else {
            return Err(TestCaseError::fail("seed"));
        };
        let Ok(kp) = SoftwareKeyPair::from_seed(KeyAlgorithm::Secp256r1, seed) else {
            return Ok(());
        };
        let ondex = use_ondex.then_some(index);
        let Ok(sig) = kp.sign_indexed(&payload, index, ondex) else {
            return Err(TestCaseError::fail("sign_indexed"));
        };
        let Ok(parsed) = P256Signature::from_slice(sig.raw()) else {
            return Err(TestCaseError::fail("parse p256 sig"));
        };
        prop_assert!(parsed.normalize_s().is_none());
        prop_assert!(verify(kp.verifying_key().as_matter(), &payload, &sig).is_ok());

        let Ok(cigar) = kp.sign_unindexed(&payload) else {
            return Err(TestCaseError::fail("sign_unindexed"));
        };
        let Ok(parsed_cigar) = P256Signature::from_slice(cigar.raw()) else {
            return Err(TestCaseError::fail("parse p256 cigar"));
        };
        prop_assert!(parsed_cigar.normalize_s().is_none());
        prop_assert!(verify(kp.verifying_key().as_matter(), &payload, &cigar).is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn end_to_end_controller_custody_and_verifier_stay_synchronized(
        seed_raw in any::<[u8; 32]>(),
        ops in prop::collection::vec(arb_e2e_op(), 1..14),
    ) {
        let verifier = Verifier::new(VerificationPolicy::standard());
        let Ok(seed) = seed_from_raw(seed_raw) else {
            return Err(TestCaseError::fail("seed"));
        };
        let Ok(custody) = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed) else {
            return Err(TestCaseError::fail("custody"));
        };
        let Ok(cfg) = InceptionConfig::from_custody(&custody) else {
            return Err(TestCaseError::fail("cfg"));
        };
        let Ok(incepted) = incept(&custody, &cfg) else {
            return Err(TestCaseError::fail("icp"));
        };
        let stream = incepted.inception_frame.as_bytes().to_vec();
        let Ok(kel) = verifier.verify_kel_stream(&stream) else {
            return Err(TestCaseError::fail("kel0"));
        };
        let mut harness = E2eHarness {
            verifier,
            seed_raw,
            custody,
            ctrl: incepted.controller,
            stream,
            kel,
        };
        for op in ops {
            step_e2e_op(&mut harness, op)?;
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn promotion_ticket_and_command_id_round_trip_serde(
        cmd_bytes in any::<[u8; 16]>(),
        ticket_bytes in prop::collection::vec(any::<u8>(), 1..128),
    ) {
        if cmd_bytes == [0u8; 16] {
            prop_assert!(RotationCommandId::new(cmd_bytes).is_err());
        } else {
            let Ok(cmd) = RotationCommandId::new(cmd_bytes) else {
                return Err(TestCaseError::fail("valid cmd"));
            };
            let Ok(json) = serde_json::to_string(&cmd) else {
                return Err(TestCaseError::fail("ser cmd"));
            };
            let Ok(back) = serde_json::from_str::<RotationCommandId>(&json) else {
                return Err(TestCaseError::fail("de cmd"));
            };
            prop_assert_eq!(back, cmd);
        }
        let Ok(ticket) = PromotionTicket::new(ticket_bytes) else {
            return Err(TestCaseError::fail("ticket"));
        };
        let Ok(json) = serde_json::to_string(&ticket) else {
            return Err(TestCaseError::fail("ser ticket"));
        };
        let Ok(back) = serde_json::from_str::<PromotionTicket>(&json) else {
            return Err(TestCaseError::fail("de ticket"));
        };
        prop_assert_eq!(back, ticket);
    }
}
