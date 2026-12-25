//! Kani bounded model-checking proofs for [`CaveatCore`](crate::caveat::CaveatCore) meet
//! semilattice laws and directed edge-attenuation invariants.

mod kani_proofs {
    use crate::caveat::{AttenuationViolation, CaveatCore, OpBitmask};

    fn symbolic_caveat_core() -> CaveatCore {
        CaveatCore {
            allowed_ops: OpBitmask::new(kani::any()),
            not_before_unix_s: kani::any(),
            expires_at_unix_s: kani::any(),
            remaining_delegation_depth: kani::any(),
        }
    }

    #[kani::proof]
    fn proof_caveat_core_meet_idempotent_commutative_associative() {
        let a = symbolic_caveat_core();
        let b = symbolic_caveat_core();
        let c = symbolic_caveat_core();

        assert!(a.meet(a) == a);
        assert!(a.meet(b) == b.meet(a));
        assert!(a.meet(b).meet(c) == a.meet(b.meet(c)));
    }

    #[kani::proof]
    fn proof_caveat_core_verify_attenuation_soundness_and_zero_depth() {
        let parent = symbolic_caveat_core();
        let child = symbolic_caveat_core();

        let verdict = parent.verify_attenuation(child);
        if parent.remaining_delegation_depth == 0 {
            assert!(matches!(verdict, Err(AttenuationViolation::DepthExhausted)));
        }
        if let Ok(attenuated) = verdict {
            assert!(parent.remaining_delegation_depth > 0);
            assert!(child.remaining_delegation_depth < parent.remaining_delegation_depth);
            assert!((child.allowed_ops.bits & !parent.allowed_ops.bits) == 0);
            assert!(child.not_before_unix_s >= parent.not_before_unix_s);
            assert!(child.expires_at_unix_s <= parent.expires_at_unix_s);
            assert!(attenuated == child);
            assert!(parent.meet(child) == child);
        }
    }
}
