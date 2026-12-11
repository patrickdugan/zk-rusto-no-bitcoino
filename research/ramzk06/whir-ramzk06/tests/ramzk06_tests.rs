#![forbid(unsafe_code)]

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use ramzk06_whir::{
    batch_clearing::{build_batch_clearing_r1cs, generate_honest_clearing_instance},
    builder::{Builder, LinExpr, byte_val_u8, poseidon2_sponge_hash_plain},
    runner::{ProverMode, run_proof_benchmark},
    zeta_koalabear::{
        KOALABEAR_P, ZetaMode, build_zeta_koalabear_r1cs_mode, generate_honest_matrix_instance,
    },
};
use sha2::{Digest, Sha256};
use spartan_whir_ramzk06::{SoundnessAssumption, engine::F, validate_satisfaction};

#[test]
fn compact_sha256_matches_reference_sha2_and_reduces_constraints() {
    let msg: Vec<u8> = (0..120u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
    let expected: [u8; 32] = Sha256::digest(&msg).into();

    let mut b_base = Builder::new_baseline();
    let in_b = b_base.input_bytes(&msg);
    let out_b = b_base.sha256_fixed(&in_b);
    let got_b: [u8; 32] = std::array::from_fn(|i| byte_val_u8(&out_b[i]));
    assert_eq!(got_b, expected);
    b_base.bind_public_bytes(&out_b, &expected);
    let (sh_b, w_b, pub_b, _, _) = b_base.finish();
    validate_satisfaction(&sh_b, &w_b, &pub_b).expect("baseline sha256 satisfied");

    let mut b_cmp = Builder::new_compact();
    let in_c = b_cmp.input_bytes(&msg);
    let out_c = b_cmp.sha256_fixed(&in_c);
    let got_c: [u8; 32] = std::array::from_fn(|i| byte_val_u8(&out_c[i]));
    assert_eq!(got_c, expected, "compact SHA-256 must match sha2 bit-for-bit");
    b_cmp.bind_public_bytes(&out_c, &expected);
    let (sh_c, w_c, pub_c, _, _) = b_cmp.finish();
    validate_satisfaction(&sh_c, &w_c, &pub_c).expect("compact sha256 satisfied");

    let nnz_b = sh_b.a.entries.len() + sh_b.b.entries.len() + sh_b.c.entries.len();
    let nnz_c = sh_c.a.entries.len() + sh_c.b.entries.len() + sh_c.c.entries.len();
    assert!(
        sh_c.num_cons < sh_b.num_cons && nnz_c < nnz_b,
        "compact SHA-256 must cut constraints ({} vs {}) and nnz ({} vs {})",
        sh_c.num_cons,
        sh_b.num_cons,
        nnz_c,
        nnz_b
    );
}

#[test]
fn compact_poseidon2_matches_plonky3_and_slashes_zeta_nnz() {
    let inputs: Vec<F> = (0..16u32).map(|i| F::from_u32(i * 12345 + 7)).collect();
    let tag = F::from_u32(0x1234_5678);
    let expected = poseidon2_sponge_hash_plain(tag, &inputs);

    let mut b = Builder::new_compact();
    let exprs: Vec<LinExpr> = inputs
        .iter()
        .map(|&v| {
            // Feed wide 30-bit bit-packed expressions just like ZetaProofs!
            let wire = b.allocate_field(v).wire;
            let bits = b.constrain_unsigned_bits(
                vec![(wire, F::ONE)],
                v.as_canonical_u32(),
                30,
            );
            let mut e = LinExpr::zero();
            for (bit_i, bit) in bits.iter().enumerate() {
                let coeff = F::from_u32(1u32 << bit_i);
                e.terms.push(bit.term(coeff).unwrap());
                if bit.value {
                    e.value += coeff;
                }
            }
            e
        })
        .collect();
    let out = b.poseidon2_sponge_hash(tag, &exprs);
    for k in 0..8 {
        assert_eq!(out[k].value, expected[k]);
        b.bind_public_field(out[k].terms.clone(), expected[k]);
    }
    let (shape, wit, pub_in, _, _) = b.finish();
    validate_satisfaction(&shape, &wit, &pub_in)
        .expect("compact Poseidon2-16 must satisfy R1CS");

    // Verify massive nnz drop on Zeta CRT n=16!
    let inst = generate_honest_matrix_instance(16, 42);
    let (sh_b, w_b, p_b, acc_b) = build_zeta_koalabear_r1cs_mode(&inst, ZetaMode::Crt, false);
    let (sh_c, w_c, p_c, acc_c) = build_zeta_koalabear_r1cs_mode(&inst, ZetaMode::Crt, true);
    validate_satisfaction(&sh_b, &w_b, &p_b).unwrap();
    validate_satisfaction(&sh_c, &w_c, &p_c).unwrap();
    assert_eq!(acc_b.commitment_hex, acc_c.commitment_hex);
    assert!(
        acc_c.r1cs_linear_entries * 2 < acc_b.r1cs_linear_entries,
        "compact Poseidon2 must cut Zeta CRT nnz by >2x ({} vs {})",
        acc_c.r1cs_linear_entries,
        acc_b.r1cs_linear_entries
    );
}

#[test]
fn staged_full_zk_proof_verifies_in_unmodified_upstream_spartan_whir() {
    let inst = generate_honest_matrix_instance(4, 123);
    let (shape, wit, pub_in, _) = build_zeta_koalabear_r1cs_mode(&inst, ZetaMode::Direct, true);
    let rec = run_proof_benchmark(
        shape,
        wit,
        pub_in,
        ProverMode::FullZkCpuStaged,
        116,
        SoundnessAssumption::JohnsonBound,
        true,
        1,
        4096,
        None,
        true,
    )
    .expect("staged Full-ZK proof must verify in unmodified upstream spartan-whir@14d6da42");
    assert!(rec.verified_in_process);
    assert!(rec.tamper_rejected_in_process);
    assert_eq!(rec.verified_by_unmodified_upstream_cpu, Some(true));
}

#[test]
fn poseidon12_octic_128bit_live_proof_johnson_and_unique_decoding() {
    let inst = generate_honest_matrix_instance(4, 321);
    for soundness in [
        SoundnessAssumption::JohnsonBound,
        SoundnessAssumption::UniqueDecoding,
    ] {
        let (shape, wit, pub_in, _) = build_zeta_koalabear_r1cs_mode(&inst, ZetaMode::Direct, true);
        let rec = run_proof_benchmark(
            shape,
            wit,
            pub_in,
            ProverMode::FullZkCpu128,
            128,
            soundness,
            true,
            1,
            4096,
            None,
            false,
        )
        .unwrap_or_else(|e| panic!("128-bit {soundness:?} failed: {e}"));
        assert!(rec.verified_in_process);
        assert!(rec.tamper_rejected_in_process);
        assert_eq!(rec.security_budget.engine_digest_elems, 12);
        assert_eq!(rec.security_budget.extension_degree, 8);
        assert!(rec.security_budget.composed_budget.attainable_bits >= 128);
    }
}

#[test]
fn batch_clearing_direct_field_crt_honest_and_negative_tamper_controls() {
    let inst = generate_honest_clearing_instance(8, 2026);
    assert!(
        inst.b_init.iter().any(|&v| v < 0),
        "synthetic clearing workload must exercise negative signed initial balance"
    );

    let mut digests = Vec::new();
    for mode in [ZetaMode::Direct, ZetaMode::Field, ZetaMode::Crt] {
        let (shape, wit, pub_in, acc) = build_batch_clearing_r1cs(&inst, mode);
        assert!(acc.zero_wrap_certified);
        validate_satisfaction(&shape, &wit, &pub_in)
            .unwrap_or_else(|e| panic!("honest clearing {mode:?} unsatisfied: {e:?}"));
        digests.push((acc.com_pre_hex, acc.com_e_hex, acc.com_post_hex));

        // Tamper 1: public commitment tamper must fail R1CS!
        let mut bad_pub = pub_in.clone();
        bad_pub[2] += F::ONE;
        assert!(
            validate_satisfaction(&shape, &wit, &bad_pub).is_err(),
            "commitment tamper must fail ({mode:?})"
        );

        // Tamper 2: conservation break (phantom balance inflation) must fail R1CS!
        let mut bad_cons = inst.clone();
        bad_cons.b_post[0] += 1;
        let (sh_c, w_c, p_c, _) = build_batch_clearing_r1cs(&bad_cons, mode);
        assert!(
            validate_satisfaction(&sh_c, &w_c, &p_c).is_err(),
            "conservation break must fail ({mode:?})"
        );

        // Tamper 3: modular wrap attack E[0][0] += P_KB (passes mod P_KB, fails exact integer!)
        let mut bad_wrap = inst.clone();
        bad_wrap.e[0][0] += KOALABEAR_P as i64;
        bad_wrap.b_post[0] += KOALABEAR_P as i64;
        let (sh_w, w_w, p_w, _) = build_batch_clearing_r1cs(&bad_wrap, mode);
        assert!(
            validate_satisfaction(&sh_w, &w_w, &p_w).is_err(),
            "KoalaBear modular wrap attack E += P_KB must fail ({mode:?})"
        );
    }
    // Identical commitments across direct, field, and crt!
    assert_eq!(digests[0], digests[1]);
    assert_eq!(digests[1], digests[2]);

    // Tamper 4: insolvency (B_post[0] < 0) rejected cleanly when witness tries negative balance
    let mut bad_insolv = inst.clone();
    bad_insolv.b_init[0] -= bad_insolv.b_post[0] + 1;
    bad_insolv.b_post[0] = 0;
    for mode in [ZetaMode::Direct, ZetaMode::Field, ZetaMode::Crt] {
        let (sh_i, w_i, p_i, _) = build_batch_clearing_r1cs(&bad_insolv, mode);
        assert!(
            validate_satisfaction(&sh_i, &w_i, &p_i).is_err(),
            "insolvency must fail ({mode:?})"
        );
    }
}
