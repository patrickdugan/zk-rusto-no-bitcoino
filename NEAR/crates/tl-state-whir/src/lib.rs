//! `tl-state-whir` — Verifier-only bounded executable TradeLayer state-transition proof system
//! built on **unchanged `whir-verifier-core` (`#96` @ `3c6898b7`)**.
//!
//! # Statement Scope (Strictly Honest)
//! Proves a bounded, executable 2-transaction, 4-account TradeLayer bridge state transition
//! (`DepositMint`, `Transfer`, `ExitBurn`, `NoOp`) with:
//! - Authenticated symmetric 256-bit Goldilocks Poseidon2 prior & next state roots
//! - Exact global & per-step token conservation + 60-bit base-4 non-underflow/non-overflow range checks
//! - Sequential processed transaction order (`tx_order_root`)
//! - Global nullifier accumulator (`nullifier_root_in -> nullifier_root_out`)
//! - Authorized exit commitment (`exit_acc_in -> exit_acc_out`) bound directly to public
//!   `TLSTMT02` `statement_hash`, `exit_root`, and `(exit_id, near_dest_hash, exit_amount)`.
//!
//! Does NOT prove full unbounded Bitcoin/TradeLayer consensus (`full_tl_consensus_verified = false`).

#![forbid(unsafe_code)]

pub mod air;
pub mod poseidon2;
pub mod state;
pub mod verifier;

#[cfg(test)]
mod tests {
    use ark_ff::PrimeField;
    use whir_verifier_core::algebra::{
        eq_weights,
        fields::{Field64, Field64_3},
    };

    use crate::{
        air::{
            audit_trace_rows, build_trace_rows, eval_eq_shift, TRACE_LOG_ROWS, TRACE_ROWS,
        },
        poseidon2::{permute, GoldilocksLift},
        state::{execute_transition, TlStateW11, TlTxW11},
        verifier::TlStateCircuitPolicy,
    };

    #[test]
    fn inv6_constant_is_exact_in_goldilocks() {
        let six = Field64::new(6);
        let inv6 = Field64::new(0xd555_5554_8000_0001);
        assert_eq!(six * inv6, Field64::new(1));
        assert_eq!(
            Field64::new(2) * Field64::new(crate::poseidon2::GOLDILOCKS_INV_2),
            Field64::new(1)
        );
    }

    #[test]
    fn poseidon2_matches_between_base_and_ext_fields() {
        let input = [
            Field64::new(1),
            Field64::new(2),
            Field64::new(3),
            Field64::new(4),
            Field64::new(5),
            Field64::new(6),
            Field64::new(7),
            Field64::new(8),
        ];
        let out_base = permute(input);
        let input_ext = input.map(|x| Field64_3::from_gl_u64(x.into_bigint().0[0]));
        let out_ext = permute(input_ext);
        for i in 0..8 {
            assert_eq!(
                out_ext[i],
                Field64_3::from_gl_u64(out_base[i].into_bigint().0[0])
            );
        }
    }

    #[test]
    fn eq_shift_matches_bruteforce_over_hypercube() {
        let r: Vec<Field64_3> = (0..TRACE_LOG_ROWS)
            .map(|i| Field64_3::from_gl_u64(17 + 13 * i as u64))
            .collect();
        let x: Vec<Field64_3> = (0..TRACE_LOG_ROWS)
            .map(|i| Field64_3::from_gl_u64(91 + 29 * i as u64))
            .collect();
        let eq_r = eq_weights(&r);
        let eq_x = eq_weights(&x);
        let mut expected = Field64_3::from_gl_u64(0);
        for (a, &eq_ra) in eq_r.iter().enumerate().take(TRACE_ROWS) {
            let b = (a + 1) & (TRACE_ROWS - 1);
            expected += eq_ra * eq_x[b];
        }
        assert_eq!(eval_eq_shift(&r, &x), expected);
    }

    #[test]
    fn valid_1tx_and_2tx_chained_transitions_satisfy_every_air_gate() {
        let domain = [0x42u8; 32];
        let s0 = TlStateW11::genesis(domain);

        // Epoch 1: smallest valid DepositMint (1 tx + NoOp)
        let w1 = execute_transition(
            &s0,
            [
                TlTxW11::deposit_mint(0, 5_000_000, [0x11u8; 32]),
                TlTxW11::noop(),
            ],
            [0xaau8; 32],
            [0xbbu8; 32],
        )
        .expect("epoch 1 transition");
        let rows1 = build_trace_rows(&w1).expect("build trace 1");
        let pi1 = w1.public_inputs.parse_and_validate().unwrap();
        audit_trace_rows(&rows1, &pi1).expect("epoch 1 trace satisfies every AIR gate");

        // Epoch 2: ordered 2-tx Transfer(Alice->Bob, 2M) then ExitBurn(Bob, 2M)
        let w2 = execute_transition(
            &w1.next_state,
            [
                TlTxW11::transfer(0, 1, 2_000_000, [0x22u8; 32]),
                TlTxW11::exit_burn(1, 2_000_000, [0x33u8; 32], [0x44u8; 32]),
            ],
            [0xccu8; 32],
            [0xddu8; 32],
        )
        .expect("epoch 2 transition");
        assert_eq!(w2.public_inputs.prev_state_root_hex, w1.public_inputs.next_state_root_hex);
        let rows2 = build_trace_rows(&w2).expect("build trace 2");
        let pi2 = w2.public_inputs.parse_and_validate().unwrap();
        audit_trace_rows(&rows2, &pi2).expect("epoch 2 trace satisfies every AIR gate");

        // Epoch 2b (alternative smallest valid 1-tx ExitBurn directly from Alice's balance)
        let w_min = execute_transition(
            &w1.next_state,
            [
                TlTxW11::exit_burn(0, 1_000_000, [0x55u8; 32], [0x66u8; 32]),
                TlTxW11::noop(),
            ],
            [0xeeu8; 32],
            [0xffu8; 32],
        )
        .expect("smallest 1-tx exit burn");
        let rows_min = build_trace_rows(&w_min).expect("build min trace");
        let pi_min = w_min.public_inputs.parse_and_validate().unwrap();
        audit_trace_rows(&rows_min, &pi_min).expect("smallest 1-tx exit burn trace satisfies AIR");

        // Deliberate witness tampering must fail audit_trace_rows!
        let mut tampered = rows2;
        tampered[103][9] += Field64::new(1); // tamper burned amount by +1
        assert!(audit_trace_rows(&tampered, &pi2).is_err());

        // Policy derivation & validation for both Standard & ZeroKnowledge
        for zk in [false, true] {
            let pol = TlStateCircuitPolicy::build(zk, whir_verifier_core::hash::native_keccak256)
                .expect("build circuit policy");
            let (_, _, resolved_zk) = pol
                .validate_and_resolve(whir_verifier_core::hash::native_keccak256)
                .expect("validate circuit policy");
            assert_eq!(resolved_zk, zk);

            // Weakened pow_bits must reject
            let mut weak = pol.clone();
            weak.pow_bits = 19;
            assert!(weak
                .validate_and_resolve(whir_verifier_core::hash::native_keccak256)
                .is_err());
        }
    }
}
