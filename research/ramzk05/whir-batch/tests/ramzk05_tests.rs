use std::path::PathBuf;

use p3_field::PrimeCharacteristicRing;
use p3_symmetric::Permutation;
use ramzk05_whir_batch::{
    bitcoin_tx::load_batch_instance,
    builder::{Builder, LinExpr, poseidon2_sponge_hash_plain},
    payment_batch::{BatchStrategy, build_batch_payment_r1cs, build_single_payment_r1cs},
    whir_runner::run_full_zk_cpu,
    zeta_koalabear::{
        KOALABEAR_P, ZetaMode, build_zeta_koalabear_r1cs, generate_honest_matrix_instance,
    },
};
use spartan_whir::{engine::F, validate_satisfaction};

fn workload_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("fixtures/regtest_batch_workload.json")
}

#[test]
fn poseidon2_r1cs_matches_plonky3_bit_for_bit() {
    let input_u32: [u32; 16] = [
        1, 2, 3, 4, 5, 6, 7, 8, 999_999, 1_234_567, 42, 0, 2_130_706_432, 777, 888, 999,
    ];
    let mut expected: [F; 16] = input_u32.map(F::from_u32);
    let perm = p3_koala_bear::default_koalabear_poseidon2_16();
    perm.permute_mut(&mut expected);

    let mut b = Builder::default();
    let mut state: [LinExpr; 16] = std::array::from_fn(|i| {
        let v = b.allocate_field(F::from_u32(input_u32[i]));
        LinExpr::from_var(v)
    });
    b.poseidon2_permute_16(&mut state);
    for i in 0..16 {
        assert_eq!(state[i].value, expected[i], "lane {i} mismatch");
        b.bind_public_field(state[i].terms.clone(), expected[i]);
    }
    let (shape, witness, public_inputs, _, perms) = b.finish();
    assert_eq!(perms, 1);
    assert_eq!(shape.num_cons, 296 + 16);
    validate_satisfaction(&shape, &witness, &public_inputs).expect("poseidon2 r1cs valid");

    // Also verify sponge helper parity.
    let mut bs = Builder::default();
    let msg: Vec<F> = (0..19).map(|k| F::from_u32(1000 + k * 37)).collect();
    let msg_exprs: Vec<LinExpr> = msg
        .iter()
        .map(|&v| LinExpr::from_var(bs.allocate_field(v)))
        .collect();
    let out_exprs = bs.poseidon2_sponge_hash(F::from_u32(12345), &msg_exprs);
    let out_plain = poseidon2_sponge_hash_plain(F::from_u32(12345), &msg);
    for i in 0..8 {
        assert_eq!(out_exprs[i].value, out_plain[i]);
        bs.bind_public_field(out_exprs[i].terms.clone(), out_plain[i]);
    }
    let (ss, sw, sp, _, _) = bs.finish();
    validate_satisfaction(&ss, &sw, &sp).expect("poseidon2 sponge r1cs valid");
}

#[test]
fn ramzk04_single_payment_constraint_parity_and_batch_satisfaction() {
    let wf = workload_path();

    // 1. multi_block B=1 (depth 4) must match RAMZK-04's exact 604,530 constraints & 19 SHA-256 blocks!
    let mb1 = load_batch_instance(&wf, "multi_block", 1).unwrap();
    let (s1, w1, p1, a1) = build_single_payment_r1cs(&mb1.payments[0], mb1.max_merkle_depth);
    assert_eq!(a1.num_cons, 604_530, "exact RAMZK-04 baseline parity");
    assert_eq!(a1.sha256_compression_blocks, 19);
    assert_eq!(p1.len(), 79);
    validate_satisfaction(&s1, &w1, &p1).expect("single depth-4 satisfied");

    // 2. Verify all three batch strategies satisfy R1CS on same_block B=4 and multi_block B=4.
    for topo in ["same_block", "multi_block"] {
        let inst = load_batch_instance(&wf, topo, 4).unwrap();
        let mut cons_by_strat = Vec::new();
        for strat in [
            BatchStrategy::CombinedNaive,
            BatchStrategy::SharedHeader,
            BatchStrategy::SharedMerkleMultiproof,
        ] {
            let (shape, witness, pub_in, acc) = build_batch_payment_r1cs(&inst, strat);
            validate_satisfaction(&shape, &witness, &pub_in)
                .unwrap_or_else(|e| panic!("{topo}/{strat:?} failed: {e:?}"));
            cons_by_strat.push((strat, acc.num_cons, acc.sha256_compression_blocks));
        }
        // On same_block B=4, shared_merkle_multiproof must strictly save constraints over shared_header and combined_naive!
        if topo == "same_block" {
            assert!(cons_by_strat[2].1 < cons_by_strat[1].1);
            assert!(cons_by_strat[1].1 < cons_by_strat[0].1);
        }
    }

    // 3. Verify negative tamper on public amount is rejected by R1CS satisfaction.
    let sb2 = load_batch_instance(&wf, "same_block", 2).unwrap();
    let (shape, witness, mut bad_pub, _) =
        build_batch_payment_r1cs(&sb2, BatchStrategy::SharedMerkleMultiproof);
    let last = bad_pub.len() - 1;
    bad_pub[last] += F::ONE;
    assert!(validate_satisfaction(&shape, &witness, &bad_pub).is_err());
}

#[test]
fn zeta_koalabear_honest_modes_and_negative_wrap_controls() {
    for &n in &[4usize, 8, 16] {
        let inst = generate_honest_matrix_instance(n, 0x2026_1211_0500);
        // Confirm matrix product actually exceeds P_KoalaBear so wrapping protection is genuinely exercised!
        assert!(
            inst.c[0][0].unsigned_abs() > KOALABEAR_P || n == 4,
            "extremal fixture exercises multi-limb range"
        );
        let mut coms = Vec::new();
        for mode in [ZetaMode::Direct, ZetaMode::Field, ZetaMode::Crt] {
            let (shape, witness, pub_in, acc) = build_zeta_koalabear_r1cs(&inst, mode);
            assert!(acc.zero_wrap_certified);
            validate_satisfaction(&shape, &witness, &pub_in)
                .unwrap_or_else(|e| panic!("n={n} {mode:?} honest failed: {e:?}"));
            coms.push(acc.commitment_hex);

            // Negative control 1: tampered C[0][0] + 1 must fail satisfaction.
            let mut bad_c = inst.clone();
            bad_c.c[0][0] += 1;
            let (bs, bw, bp, _) = build_zeta_koalabear_r1cs(&bad_c, mode);
            assert!(
                validate_satisfaction(&bs, &bw, &bp).is_err(),
                "n={n} {mode:?} accepted C[0][0]+1"
            );

            // Negative control 2: KoalaBear modular wrap attack C[0][0] + P_KB must fail satisfaction!
            let mut wrap_c = inst.clone();
            wrap_c.c[0][0] += KOALABEAR_P as i64;
            let (ws, ww, wp, _) = build_zeta_koalabear_r1cs(&wrap_c, mode);
            assert!(
                validate_satisfaction(&ws, &ww, &wp).is_err(),
                "n={n} {mode:?} accepted KoalaBear wrap C[0][0]+P_KB!"
            );
        }
        // All three modes share the exact same blinding-salted Poseidon2 input commitment!
        assert_eq!(coms[0], coms[1]);
        assert_eq!(coms[1], coms[2]);
    }

    // Live Full-ZK WHIR prove + verify + SPC2 compression round-trip on n=4 for all 3 modes.
    let inst4 = generate_honest_matrix_instance(4, 0x2026_1211_0500);
    for mode in [ZetaMode::Direct, ZetaMode::Field, ZetaMode::Crt] {
        let (shape, witness, pub_in, _) = build_zeta_koalabear_r1cs(&inst4, mode);
        let run = run_full_zk_cpu(
            shape,
            witness,
            pub_in,
            1,
            &[("tampered_com0", 0), ("tampered_pub8", 8)],
            true,
        )
        .unwrap_or_else(|e| panic!("n=4 {mode:?} full-zk failed: {e}"));
        assert!(run.verified);
        assert_eq!(run.compressed_spc2_verified, Some(true));
        assert!(run.tamper_checks.iter().all(|c| c.rejected));
    }
}
