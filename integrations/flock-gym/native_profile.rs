// PQGC-01B diagnostic: matched native verifier counters, not a synthesized circuit.
use std::{array::from_fn, env, fs, sync::atomic::Ordering::Relaxed, time::Instant};
use flock_core::{field::gf2_128::op_count, test_rng::Rng};
use flock_prover::{
    challenger::{FsChallenger, fs_count},
    init_perf_thread_pool,
    merkle::{HashKind, hash_count},
    pcs::ligerito::LigeritoProfile,
    proof_io::R1csProofBundleLigerito,
    r1cs_hashes::blake3::{Blake3Setup, Compression},
};
const DOMAIN: &[u8] = b"pqgc01b/native-profile/v2";
fn challenger(chain: bool, domain: &[u8]) -> FsChallenger {
    if chain { FsChallenger::with_chained_blake3(domain) }
    else { FsChallenger::with_hash(domain, HashKind::Blake3) }
}
fn run(profile: LigeritoProfile, name: &str, chain: bool, blocks: &[Compression]) {
    let mode = if chain { "chain" } else { "tree" };
    let label = format!("{name}-{mode}");
    let setup = Blake3Setup::with_profile(blocks.len(), profile);
    assert_eq!(setup.pcs_params.merkle_hash, HashKind::Blake3);
    let mut ch_p = challenger(chain, DOMAIN);
    let t = Instant::now();
    let (proof, commitment, _) = setup.prove_fast(blocks, &mut ch_p);
    let prove_ms = t.elapsed().as_millis();
    let bundle = R1csProofBundleLigerito { commitment, proof };
    let bytes = bundle.to_bytes();
    fs::write(format!("receipts/{label}.proof.bin"), &bytes).unwrap();
    let decoded = R1csProofBundleLigerito::from_bytes(&bytes).expect("proof roundtrip");
    hash_count::reset();
    hash_count::PQGC_B3_LEAF_CALLS.store(0, Relaxed);
    hash_count::PQGC_B3_PAIR_CALLS.store(0, Relaxed);
    fs_count::reset();
    op_count::reset();
    fs_count::PQGC_TREE_ROWS.store(0, Relaxed);
    fs_count::PQGC_CHAIN_ROWS.store(0, Relaxed);
    fs_count::PQGC_FUSED_POW.store(0, Relaxed);
    op_count::PQGC_UNREDUCED.store(0, Relaxed);
    let mut ch_v = challenger(chain, DOMAIN);
    let t = Instant::now();
    setup.verify(&decoded.commitment, &decoded.proof, &mut ch_v).expect("honest verification");
    let verify_ms = t.elapsed().as_millis();
    let (leaf_calls, leaf_compr, pairs) = hash_count::snapshot();
    assert_eq!(hash_count::PQGC_B3_LEAF_CALLS.load(Relaxed), leaf_calls, "all counted leaves must be scalar BLAKE3 calls");
    assert_eq!(hash_count::PQGC_B3_PAIR_CALLS.load(Relaxed), pairs, "all counted pairs must be scalar BLAKE3 calls");
    let (squeezes, squeezed_bytes, pow) = fs_count::snapshot();
    let tree_rows = fs_count::PQGC_TREE_ROWS.load(Relaxed);
    let chain_rows = fs_count::PQGC_CHAIN_ROWS.load(Relaxed);
    let fused_pow = fs_count::PQGC_FUSED_POW.load(Relaxed);
    let standalone_pow = pow.checked_sub(fused_pow).expect("pow ledger");
    let mul = op_count::snapshot();
    let unreduced = op_count::PQGC_UNREDUCED.load(Relaxed);
    assert!(leaf_calls > 0 && leaf_compr > 0 && pairs > 0);
    assert!(mul.native_muls > 0);
    if chain { assert!(chain_rows > 0 && tree_rows == 0); }
    else { assert!(tree_rows > 0 && chain_rows == 0 && fused_pow == 0); }
    // Pair calls are one compression for this BLAKE3 profile.
    // Standalone BLAKE3 PoW uses exactly one 64-byte block.
    let hash_rows = leaf_compr + pairs + tree_rows + chain_rows + standalone_pow;
    let hash_ands = hash_rows * 10_298;
    let counted_mul_proxy = (mul.native_muls + unreduced) * 2_187;
    let mut wrong = challenger(chain, b"pqgc01b/wrong-domain");
    assert!(setup.verify(&decoded.commitment, &decoded.proof, &mut wrong).is_err());
    let mut wrong_cap = decoded.commitment.clone();
    wrong_cap.cap[0][0] ^= 1;
    let mut correct = challenger(chain, DOMAIN);
    assert!(setup.verify(&wrong_cap, &decoded.proof, &mut correct).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(R1csProofBundleLigerito::from_bytes(&trailing).is_err());
    let row = format!("{{{}}}", [
        format!("\"schema\":{:?}", "pqgc01b-native-profile/v2"),
        format!("\"profile\":{:?}", name),
        format!("\"transcript\":{:?}", mode),
        format!("\"m\":{}", setup.m()),
        format!("\"pcs_m\":{}", setup.pcs_params.m),
        format!("\"blocks\":{}", blocks.len()),
        format!("\"proof_bundle_bytes\":{}", bytes.len()),
        format!("\"prove_ms\":{}", prove_ms),
        format!("\"verify_ms\":{}", verify_ms),
        format!("\"merkle_leaf_calls\":{}", leaf_calls),
        format!("\"merkle_leaf_compressions\":{}", leaf_compr),
        format!("\"merkle_pair_calls\":{}", pairs),
        format!("\"merkle_hash\":{:?}", "blake3"),
        format!("\"fs_squeezes\":{}", squeezes),
        format!("\"fs_squeezed_bytes\":{}", squeezed_bytes),
        format!("\"fs_tree_schedule_rows\":{}", tree_rows),
        format!("\"fs_chain_compressions\":{}", chain_rows),
        format!("\"pow_calls\":{}", pow),
        format!("\"fused_pow\":{}", fused_pow),
        format!("\"standalone_pow\":{}", standalone_pow),
        format!("\"hash_compression_proxy\":{}", hash_rows),
        format!("\"hash_and_proxy\":{}", hash_ands),
        format!("\"f128_mul_calls_including_inv\":{}", mul.native_muls),
        format!("\"f128_inv_calls\":{}", mul.invs),
        format!("\"f128_mul_calls_excluding_inv\":{}", mul.muls_excluding_inv()),
        format!("\"f128_mul_unreduced_calls\":{}", unreduced),
        format!("\"counted_mul_and_proxy\":{}", counted_mul_proxy),
        format!("\"wrong_domain_rejected\":{}", true),
        format!("\"wrong_cap_rejected\":{}", true),
        format!("\"trailing_byte_rejected\":{}", true),
        format!("\"merkle_kind_coverage\":{}", true),
        format!("\"complete_gate_count\":{}", false),
        format!("\"pq_security_qualified\":{}", false),
    ].join(","));
    println!("PQGC_PROFILE {row}");
    fs::write(format!("receipts/{label}.json"), &row).unwrap();
}
fn main() {
    assert!(env::var_os("FLOCK_NO_GRIND").is_none(), "no grinding bypass");
    init_perf_thread_pool();
    fs::create_dir_all("receipts").unwrap();
    let mut rng = Rng::new(0xC0DE_001B);
    let blocks: Vec<Compression> = (0..256).map(|_| {
        let cv: [u32; 8] = from_fn(|_| rng.next_u32());
        let m: [u32; 16] = from_fn(|_| rng.next_u32());
        (cv, m, rng.next_u32() as u64, 64u32, 11u32)
    }).collect();
    for (profile, name) in [(LigeritoProfile::Fast, "fast"), (LigeritoProfile::Slim, "slim")] {
        for chain in [false, true] {
            run(profile, name, chain, &blocks);
        }
    }
}
