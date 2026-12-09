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
use flock_core::zerocheck::multilinear::{PQGC_INTERPOLATION, pqgc_warm_interpolation, lagrange_weights_naive, lagrange_weights_lambda_naive, interpolate_at_z_on_lambda, interpolate_at_z_combined};
use flock_core::field::{F128, F256, PHI_8_TABLE, mul_by_x};
use flock_core::pcs::ligerito::{pqgc_lane_test,pqgc_warm_novel,pqgc_novel_test,PQGC_CAP_CAPTURE,PQGC_CAP_LEVELS};
use std::path::PathBuf;
fn receipt_path(name:&str)->PathBuf { let p=PathBuf::from(env::var_os("PQGC_RECEIPT_DIR").expect("absolute receipt directory")); assert!(p.is_absolute()); p.join(name) }
use flock_multilinear::{PQGC_EQ_BUTTERFLY, eq_table_scaled, IndexOrder};
use flock_core::lincheck::{CscCircuit, LincheckCircuit, PQGC_MATRIX_MODE, PQGC_MATRIX_USED, PQGC_MATRIX_ROWS, PQGC_MATRIX_COLS, PQGC_MATRIX_A_GROUPS, PQGC_MATRIX_B_GROUPS, PQGC_MATRIX_PAIR_GROUPS};
use flock_core::r1cs::SparseBinaryMatrix;
use flock_core::lincheck::{PQGC_RANK_MODE,PQGC_RANK_CALLS,PQGC_RANK_PRODUCTS,PQGC_RANK_BASIS,PQGC_RANK_COEFF_XORS};
use flock_core::pcs::jagged::{pqgc_boundary_test,pqgc_eq_test};
use flock_core::lincheck::{PQGC_DAG_CALLS,PQGC_DAG_WORD_XORS,pqgc_tensor_test,pqgc_sparse_weights,
    PQGC_TENSOR_MODE,PQGC_TENSOR_CALLS,PQGC_TENSOR_MULS,PQGC_TENSOR_PREDICTED,PQGC_TENSOR_PREFIX,PQGC_TENSOR_ORDER};
fn challenger(chain: bool, domain: &[u8]) -> FsChallenger {
    if chain { FsChallenger::with_chained_blake3(domain) }
    else { FsChallenger::with_hash(domain, HashKind::Blake3) }
}
fn run(profile: LigeritoProfile, name: &str, chain: bool, blocks: &[Compression]) {
    let mode = if chain { "chain" } else { "tree" };
    let label = format!("{name}-{mode}");
    PQGC_INTERPOLATION.store(false, Relaxed);
    PQGC_EQ_BUTTERFLY.store(false, Relaxed);
    PQGC_MATRIX_MODE.store(0, Relaxed);
    PQGC_RANK_MODE.store(0,Relaxed);
    PQGC_TENSOR_MODE.store(0,Relaxed);
    op_count::PQGC_ASSIST_MODE.store(0,Relaxed);
    op_count::PQGC_ASSIST_MEASURE.store(false,Relaxed);
    op_count::PQGC_LANE_FACTOR.store(false,Relaxed);
    op_count::PQGC_LANE_MEASURE.store(false,Relaxed);
    op_count::PQGC_NOVEL_MODE.store(0,Relaxed);
    op_count::PQGC_NOVEL_MEASURE.store(false,Relaxed);
    let setup = Blake3Setup::with_profile(blocks.len(), profile);
    assert_eq!(setup.pcs_params.merkle_hash, HashKind::Blake3);
    let mut ch_p = challenger(chain, DOMAIN);
    let t = Instant::now();
    let (proof, commitment, _) = setup.prove_fast(blocks, &mut ch_p);
    let prove_ms = t.elapsed().as_millis();
    let bundle = R1csProofBundleLigerito { commitment, proof };
    let bytes = bundle.to_bytes();
    fs::write(receipt_path(&format!("{label}.proof.bin")), &bytes).unwrap();
    let decoded = R1csProofBundleLigerito::from_bytes(&bytes).expect("proof roundtrip");
    pqgc_warm_interpolation();
    let plan_t=Instant::now();
    setup.r1cs.csc_lincheck_circuit().pqgc_warm_support_plan();
    let plan_build_us=plan_t.elapsed().as_micros();
    let seq=fs::read(receipt_path("matrix_transpose_dag.bin")).unwrap();
    let bal=fs::read(receipt_path("matrix_balanced_dag.bin")).unwrap();
    let csc=setup.r1cs.csc_lincheck_circuit();
    let t=Instant::now();
    csc.pqgc_install_dag(3,&seq).expect("certify sequential transpose");
    let sequential_certify_us=t.elapsed().as_micros();
    let t=Instant::now();
    csc.pqgc_install_dag(4,&bal).expect("certify balanced transpose");
    let balanced_certify_us=t.elapsed().as_micros();
    // A well-formed but wrong output is not installable, and neither is a
    // malformed plan. Verify with the owning CSC rather than trusting a hash.
    let mut bad=bal.clone();bad[0]^=1;
    assert!(csc.pqgc_check_dag(&bad).is_err());
    let mut bad=bal.clone();bad[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(csc.pqgc_check_dag(&bad).is_err());
    let mut bad=bal.clone();
    let first_output=bad.len()-2*16384*4;
    bad[first_output..first_output+4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(csc.pqgc_check_dag(&bad).is_err(),"well-formed but wrong first column");
    let mut bad=bal.clone();bad.push(0);
    assert!(csc.pqgc_check_dag(&bad).is_err());
    let t=Instant::now();
    csc.pqgc_warm_tensor(64,8);
    let tensor_plan_build_us=t.elapsed().as_micros();
    let mut rank_certify_us=[0u128;2];
    for (idx,width) in [64usize,256].into_iter().enumerate(){
        let bytes=fs::read(receipt_path(&format!("matrix_rank_{width}.bin"))).unwrap();
        let t=Instant::now();csc.pqgc_install_rank(width,&bytes).expect("owning-CSC rank plan certification");
        rank_certify_us[idx]=t.elapsed().as_micros();
        let mut bad=bytes.clone();bad[0]^=1;
        assert!(csc.pqgc_check_rank(&bad).is_err());
        let mut bad=bytes.clone();bad[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(csc.pqgc_check_rank(&bad).is_err());
        let mut bad=bytes.clone();bad.push(0);
        assert!(csc.pqgc_check_rank(&bad).is_err());
        let rank=u32::from_le_bytes(bytes[24..28].try_into().unwrap());
        let count=u32::from_le_bytes(bytes[32..36].try_into().unwrap()) as usize;
        assert!(rank>0&&count>0);
        let mut bad=bytes.clone();bad.drain(28..36+4*count);
        bad[24..28].copy_from_slice(&(rank-1).to_le_bytes());
        assert!(csc.pqgc_check_rank(&bad).is_err(),"missing nonzero basis column");
    }
    let mut rank_rng=Rng::new(0xc0de_015b);
    for t in 0..4 {
        let u:Vec<F128>=(0..16384).map(|i|if t==0{F128::ZERO}else if t==1&&i!=11706{F128::ZERO}else{rank_rng.f128()}).collect();
        let z:Vec<F128>=(0..64).map(|_|rank_rng.f128()).collect();
        let col:Vec<F128>=(0..8).map(|i|if t==2&&i==0{F128::ZERO}else if t==3&&i==1{F128::ONE}else{rank_rng.f128()}).collect();
        let alpha=match t{0=>F128::ZERO,1=>F128::ONE,_=>rank_rng.f128()};
        let beta=if t==0{None}else{Some(rank_rng.f128())};
        csc.pqgc_rank_numeric_test(&u,&z,&col,alpha,beta);
    }
    let novel_mode=2u8;
    let matrix_mode=4u8;
    let mut claims = None;
    let mut base_counts = None;
    let mut baseline_muls=None;
    let tensor_mode=2u8;
    let assist_mode=2u8;
    for rank_mode in [0u8,1,2] {
    let optimized=rank_mode!=0;
    PQGC_INTERPOLATION.store(true, Relaxed);
    PQGC_EQ_BUTTERFLY.store(true, Relaxed);
    PQGC_MATRIX_MODE.store(matrix_mode,Relaxed);
    PQGC_RANK_MODE.store(rank_mode,Relaxed);
    for c in [&PQGC_RANK_CALLS,&PQGC_RANK_PRODUCTS,&PQGC_RANK_BASIS,&PQGC_RANK_COEFF_XORS]{c.store(0,Relaxed);}
    PQGC_TENSOR_MODE.store(tensor_mode,Relaxed);
    op_count::PQGC_ASSIST_MODE.store(assist_mode,Relaxed);
    op_count::PQGC_ASSIST_MEASURE.store(true,Relaxed);
    for c in [&op_count::PQGC_ASSIST_EQ_CALLS,&op_count::PQGC_ASSIST_EQ_FACTORS,&op_count::PQGC_ASSIST_EQ_MULS,&op_count::PQGC_ASSIST_DP_LAYERS,&op_count::PQGC_ASSIST_DP_MULS,&op_count::PQGC_ASSIST_DP_DOT_MULS]{c.store(0,Relaxed);}
    for c in [&PQGC_TENSOR_CALLS,&PQGC_TENSOR_MULS,&PQGC_TENSOR_PREDICTED,&PQGC_TENSOR_PREFIX,&PQGC_TENSOR_ORDER]{c.store(0,Relaxed);}
    PQGC_DAG_CALLS.store(0,Relaxed);
    PQGC_DAG_WORD_XORS.store(0,Relaxed);
    op_count::PQGC_LANE_FACTOR.store(true,Relaxed);
    op_count::PQGC_NOVEL_MODE.store(novel_mode,Relaxed);
    op_count::PQGC_NOVEL_MEASURE.store(true,Relaxed);
    for c in [&op_count::PQGC_NOVEL_CALLS,&op_count::PQGC_NOVEL_QUERIES,&op_count::PQGC_NOVEL_MAP_MULS,&op_count::PQGC_NOVEL_MAP_INVS,&op_count::PQGC_NOVEL_TAIL_MULS,&op_count::PQGC_NOVEL_TOTAL_MULS,&op_count::PQGC_NOVEL_TOTAL_INVS]{c.store(0,Relaxed);}
    op_count::PQGC_LANE_MEASURE.store(true,Relaxed);
    for c in [&op_count::PQGC_LANE_CALLS,&op_count::PQGC_LANE_WORDS,&op_count::PQGC_LANE_ROWS,&op_count::PQGC_LANE_LIVE,&op_count::PQGC_LANE_BODY_MULS]{c.store(0,Relaxed);}
    for c in [&PQGC_MATRIX_USED,&PQGC_MATRIX_ROWS,&PQGC_MATRIX_COLS,&PQGC_MATRIX_A_GROUPS,&PQGC_MATRIX_B_GROUPS,&PQGC_MATRIX_PAIR_GROUPS]{c.store(0,Relaxed);}
    let arm=match rank_mode{0=>"factored-boundary",1=>"rank64",_=>"rank256"};
    let out_label = format!("{label}-{arm}");
    hash_count::reset();
    hash_count::PQGC_B3_LEAF_CALLS.store(0, Relaxed);
    hash_count::PQGC_B3_PAIR_CALLS.store(0, Relaxed);
    fs_count::reset();
    op_count::reset();
    for c in [&op_count::PQGC_EXT_FULL,&op_count::PQGC_EXT_SCALAR,&op_count::PQGC_EXT_SQUARE,&op_count::PQGC_EXT_FIXED,&op_count::PQGC_EXT_FULL_BEFORE_TAIL,&op_count::PQGC_EXT_SCALAR_BEFORE_TAIL]{c.store(0,Relaxed);}
    op_count::PQGC_INV_PAIRS.lock().unwrap().clear();
    fs_count::PQGC_TREE_ROWS.store(0, Relaxed);
    fs_count::PQGC_CHAIN_ROWS.store(0, Relaxed);
    fs_count::PQGC_FUSED_POW.store(0, Relaxed);
    op_count::PQGC_UNREDUCED.store(0, Relaxed);
    for a in [&op_count::PQGC_FIXED, &op_count::PQGC_SQUARE, &op_count::PQGC_PIOP_END, &op_count::PQGC_MATRIX_END, &op_count::PQGC_COEFF_START, &op_count::PQGC_COEFF_END, &op_count::PQGC_ASSIST_END] { a.store(0, Relaxed); }
    hash_count::PQGC_LEAF_SHAPES.lock().unwrap().clear();
    fs_count::PQGC_CHAIN_SHAPES.lock().unwrap().clear();
    hash_count::PQGC_HASH_SHAPE_CAPTURE.store(true,Relaxed);
    fs_count::PQGC_HASH_SHAPE_CAPTURE.store(true,Relaxed);
    PQGC_CAP_LEVELS.lock().unwrap().clear();
    PQGC_CAP_CAPTURE.store(true,Relaxed);
    op_count::PQGC_INV_CAPTURE.store(true,Relaxed);
    let mut ch_v = challenger(chain, DOMAIN);
    let t = Instant::now();
    let claim = setup.verify(&decoded.commitment, &decoded.proof, &mut ch_v).expect("honest verification");
    if let Some(old) = &claims { assert_eq!(&claim, old, "accepted R1CS claim changed"); } else { claims = Some(claim); }
    let verify_us = t.elapsed().as_micros();
    PQGC_CAP_CAPTURE.store(false,Relaxed);
    let cap_levels=std::mem::take(&mut *PQGC_CAP_LEVELS.lock().unwrap());
    assert_eq!(cap_levels.len(),3,"registered level count");
    let cap_json=cap_levels.join(",");
    op_count::PQGC_INV_CAPTURE.store(false,Relaxed);
    hash_count::PQGC_HASH_SHAPE_CAPTURE.store(false,Relaxed);
    fs_count::PQGC_HASH_SHAPE_CAPTURE.store(false,Relaxed);
    let leaf_shapes=std::mem::take(&mut *hash_count::PQGC_LEAF_SHAPES.lock().unwrap());
    let chain_shapes=std::mem::take(&mut *fs_count::PQGC_CHAIN_SHAPES.lock().unwrap());
    let leaf_json=leaf_shapes.iter().map(|(&len,&count)|format!("{{\"len\":{len},\"count\":{count}}}")).collect::<Vec<_>>().join(",");
    let chain_json=chain_shapes.iter().map(|(&(counter,len,flags),&count)|format!("{{\"counter\":\"{counter:016x}\",\"len\":{len},\"flags\":{flags},\"count\":{count}}}")).collect::<Vec<_>>().join(",");
    let verify_ms = verify_us/1000;
    let (leaf_calls, leaf_compr, pairs) = hash_count::snapshot();
    assert_eq!(hash_count::PQGC_B3_LEAF_CALLS.load(Relaxed), leaf_calls, "all counted leaves must be scalar BLAKE3 calls");
    assert_eq!(hash_count::PQGC_B3_PAIR_CALLS.load(Relaxed), pairs, "all counted pairs must be scalar BLAKE3 calls");
    let (squeezes, squeezed_bytes, pow) = fs_count::snapshot();
    let tree_rows = fs_count::PQGC_TREE_ROWS.load(Relaxed);
    let chain_rows = fs_count::PQGC_CHAIN_ROWS.load(Relaxed);
    let fused_pow = fs_count::PQGC_FUSED_POW.load(Relaxed);
    let standalone_pow = pow.checked_sub(fused_pow).expect("pow ledger");
    assert_eq!(leaf_shapes.values().sum::<u64>(),leaf_calls);
    assert_eq!(leaf_shapes.iter().map(|(&n,&c)|hash_count::blake3_blocks(n)*c).sum::<u64>(),leaf_compr);
    assert_eq!(chain_shapes.values().sum::<u64>(),chain_rows);
    assert_eq!(chain_shapes.iter().filter(|((counter,_,_),_)|*counter!=0).map(|(_,c)|*c).sum::<u64>(),fused_pow);
    let mul = op_count::snapshot();
    let ext_full=op_count::PQGC_EXT_FULL.load(Relaxed);
    let ext_scalar=op_count::PQGC_EXT_SCALAR.load(Relaxed);
    let ext_square=op_count::PQGC_EXT_SQUARE.load(Relaxed);
    let ext_fixed=op_count::PQGC_EXT_FIXED.load(Relaxed);
    let ext_full_before=op_count::PQGC_EXT_FULL_BEFORE_TAIL.load(Relaxed);
    let ext_scalar_before=op_count::PQGC_EXT_SCALAR_BEFORE_TAIL.load(Relaxed);
    let ext_generic=ext_full.checked_sub(ext_square+ext_fixed).expect("disjoint source tags");
    let inv_pairs=std::mem::take(&mut *op_count::PQGC_INV_PAIRS.lock().unwrap());
    assert_eq!(inv_pairs.len() as u64,mul.invs);
    let mut zero_invs=0u64;
    let valid=|x:F128,y:F128|->bool{let nonzero=x*y==F128::ONE;nonzero||(x==F128::ZERO&&y==F128::ZERO)};
    for &(x,y) in &inv_pairs{
        assert!(valid(x,y),"native reciprocal capture");
        assert!(!valid(x,y+F128::ONE),"mutated reciprocal");
        if x==F128::ZERO{zero_invs+=1;}
    }
    // Only aggregate counts leave the process.
    drop(inv_pairs);
    let unreduced = op_count::PQGC_UNREDUCED.load(Relaxed);
    let fixed = op_count::PQGC_FIXED.load(Relaxed);
    let squares = op_count::PQGC_SQUARE.load(Relaxed);
    let p = op_count::PQGC_PIOP_END.load(Relaxed);
    let m = op_count::PQGC_MATRIX_END.load(Relaxed);
    let c0 = op_count::PQGC_COEFF_START.load(Relaxed);
    let c1 = op_count::PQGC_COEFF_END.load(Relaxed);
    let a = op_count::PQGC_ASSIST_END.load(Relaxed);
    assert!(0 < p && p <= m && m <= c0 && c0 <= c1 && c1 <= a && a <= mul.native_muls, "stage ledger");
    assert_eq!(fixed, 2 * 128 * 128, "two proof-independent Moore inverse products");
    assert!(squares > 0);
    let matrix_calls=PQGC_MATRIX_USED.load(Relaxed);
    let matrix_rows=PQGC_MATRIX_ROWS.load(Relaxed);
    let matrix_cols=PQGC_MATRIX_COLS.load(Relaxed);
    let matrix_a=PQGC_MATRIX_A_GROUPS.load(Relaxed);
    let matrix_b=PQGC_MATRIX_B_GROUPS.load(Relaxed);
    let matrix_pairs=PQGC_MATRIX_PAIR_GROUPS.load(Relaxed);
    assert_eq!(matrix_calls,1,"registered single-slot hook must be exercised");
    let dag_calls=PQGC_DAG_CALLS.load(Relaxed);
    let dag_xors=PQGC_DAG_WORD_XORS.load(Relaxed);
    assert_eq!(dag_calls,1);
    assert_eq!(dag_xors,88095);
    let tensor_calls=PQGC_TENSOR_CALLS.load(Relaxed);
    let tensor_muls=PQGC_TENSOR_MULS.load(Relaxed);
    let tensor_predicted=PQGC_TENSOR_PREDICTED.load(Relaxed);
    let tensor_prefix=PQGC_TENSOR_PREFIX.load(Relaxed);
    let tensor_order=PQGC_TENSOR_ORDER.load(Relaxed);
    assert_eq!(tensor_calls,1,"actual installed tensor plan must be exercised");
    assert_eq!(tensor_predicted,tensor_muls);
    assert_eq!(tensor_muls,match tensor_mode{0=>16320,1=>11961,_=>11801});
    assert_eq!(tensor_prefix,match tensor_mode{0=>0,1=>255,_=>248});
    assert_eq!(tensor_order,if tensor_mode==2{306}else{0});
    let lane_calls=op_count::PQGC_LANE_CALLS.load(Relaxed);
    let lane_words=op_count::PQGC_LANE_WORDS.load(Relaxed);
    let lane_rows=op_count::PQGC_LANE_ROWS.load(Relaxed);
    let lane_live=op_count::PQGC_LANE_LIVE.load(Relaxed);
    let lane_body=op_count::PQGC_LANE_BODY_MULS.load(Relaxed);
    assert!(lane_calls>0&&lane_words>0);
    assert_eq!(lane_body,lane_words+2*lane_live);
    let novel_calls=op_count::PQGC_NOVEL_CALLS.load(Relaxed);
    let novel_queries=op_count::PQGC_NOVEL_QUERIES.load(Relaxed);
    let novel_map=op_count::PQGC_NOVEL_MAP_MULS.load(Relaxed);
    let novel_map_invs=op_count::PQGC_NOVEL_MAP_INVS.load(Relaxed);
    let novel_tail=op_count::PQGC_NOVEL_TAIL_MULS.load(Relaxed);
    let novel_total=op_count::PQGC_NOVEL_TOTAL_MULS.load(Relaxed);
    let novel_invs=op_count::PQGC_NOVEL_TOTAL_INVS.load(Relaxed);
    assert_eq!(novel_calls,3);
    assert_eq!(novel_queries,lane_rows);
    assert_eq!(novel_map_invs,novel_invs);
    if novel_mode!=0{assert_eq!((novel_map,novel_invs),(0,0));}
    let eq_calls=op_count::PQGC_ASSIST_EQ_CALLS.load(Relaxed);
    let eq_factors=op_count::PQGC_ASSIST_EQ_FACTORS.load(Relaxed);
    let eq_muls=op_count::PQGC_ASSIST_EQ_MULS.load(Relaxed);
    let dp_layers=op_count::PQGC_ASSIST_DP_LAYERS.load(Relaxed);
    let dp_muls=op_count::PQGC_ASSIST_DP_MULS.load(Relaxed);
    let dp_dot=op_count::PQGC_ASSIST_DP_DOT_MULS.load(Relaxed);
    assert!(eq_calls>0&&eq_factors>0&&dp_layers>0&&dp_dot>0);
    assert_eq!(eq_muls,eq_factors*if assist_mode>=1{1}else{3});
    assert_eq!(dp_muls,dp_layers*if assist_mode>=2{18}else{52});
    let rank_calls=PQGC_RANK_CALLS.load(Relaxed);
    let rank_products=PQGC_RANK_PRODUCTS.load(Relaxed);
    let rank_basis=PQGC_RANK_BASIS.load(Relaxed);
    let rank_coeff_xors=PQGC_RANK_COEFF_XORS.load(Relaxed);
    assert_eq!(rank_calls,u64::from(optimized));
    assert_eq!(rank_products,match rank_mode{0=>22597,1=>21001,_=>19712});
    assert_eq!(rank_basis,match rank_mode{0=>0,1=>20507,_=>19156});
    assert_eq!(rank_coeff_xors,match rank_mode{0=>0,1=>28171,_=>51790});
    assert_eq!(matrix_pairs,if optimized{0}else{11194});
    let outside=(m-p-rank_products,lane_body,novel_total,mul.native_muls-rank_products,mul.invs,a-c1,eq_calls,eq_factors,dp_layers,dp_dot);
    if let Some(old)=baseline_muls{assert_eq!(old,outside,"non-rank arithmetic changed");}else{baseline_muls=Some(outside);}
    op_count::PQGC_ASSIST_MEASURE.store(false,Relaxed);
    op_count::PQGC_LANE_MEASURE.store(false,Relaxed);
    op_count::PQGC_NOVEL_MEASURE.store(false,Relaxed);
    let known_nonlinear_products = mul.muls_excluding_inv().checked_sub(fixed+squares).expect("disjoint source tags") + unreduced;
    let conditional_reciprocal_proxy = (known_nonlinear_products + mul.invs) * 2187;
    assert!(ext_full>0&&ext_scalar>0);
    let ext_base=3*ext_full+2*ext_scalar;
    assert!(ext_full_before<=ext_full&&ext_scalar_before<=ext_scalar);
    let ext_tail_base=3*(ext_full-ext_full_before)+2*(ext_scalar-ext_scalar_before);
    assert!(ext_tail_base<=mul.native_muls-a,"extension tail category must fit tail ledger");
    assert!(3*ext_full_before+2*ext_scalar_before<=a,"pre-tail extension category must fit ledger");
    let remaining_base=known_nonlinear_products.checked_sub(ext_base).expect("disjoint extension and previous linear tags");
    let reweighted_ext_ands=remaining_base*675+ext_generic*1443+ext_scalar*1350+mul.invs*1057;
    assert!(leaf_calls > 0 && leaf_compr > 0 && pairs > 0);
    assert!(mul.native_muls > 0);
    if chain { assert!(chain_rows > 0 && tree_rows == 0); }
    else { assert!(tree_rows > 0 && chain_rows == 0 && fused_pow == 0); }
    // Pair calls are one compression for this BLAKE3 profile.
    // Standalone BLAKE3 PoW uses exactly one 64-byte block.
    let hash_rows = leaf_compr + pairs + tree_rows + chain_rows + standalone_pow;
    let hash_ands = hash_rows * 10_298;
    let counted_mul_proxy = (mul.native_muls + unreduced) * 2_187;
    let counts = (leaf_calls, leaf_compr, pairs, squeezes, squeezed_bytes, pow, tree_rows, chain_rows, fused_pow);
    if let Some(old) = base_counts { assert_eq!(counts, old, "hash/transcript schedule changed"); } else { base_counts = Some(counts); }
    // Repeat warmed verification for a median, without changing the saved
    // primary operation snapshots. Every repetition must return the same claim.
    let mut times=Vec::with_capacity(7);
    for _ in 0..7{
        let mut ch=challenger(chain,DOMAIN);let start=Instant::now();
        let got=setup.verify(&decoded.commitment,&decoded.proof,&mut ch).expect("timed honest verification");
        times.push(start.elapsed().as_micros());
        assert_eq!(Some(&got),claims.as_ref());
    }
    times.sort_unstable();let median_verify_us=times[3];
    let mut wrong = challenger(chain, b"pqgc01b/wrong-domain");
    assert!(setup.verify(&decoded.commitment, &decoded.proof, &mut wrong).is_err());
    let mut wrong_cap = decoded.commitment.clone();
    wrong_cap.cap[0][0] ^= 1;
    let mut correct = challenger(chain, DOMAIN);
    assert!(setup.verify(&wrong_cap, &decoded.proof, &mut correct).is_err());
    let mut bad_matrix=decoded.proof.clone();
    bad_matrix.lincheck.z_partial[0]+=F128::ONE;
    let mut correct=challenger(chain,DOMAIN);
    assert!(setup.verify(&decoded.commitment,&bad_matrix,&mut correct).is_err(),"modified lincheck vector");
    let mut bad_open=decoded.proof.clone();
    bad_open.pcs_open.inner.split_mut().ligerito.initial_proof.opened_rows[0][0]+=F128::ONE;
    let mut correct=challenger(chain,DOMAIN);
    assert!(setup.verify(&decoded.commitment,&bad_open,&mut correct).is_err(),"changed authenticated L0 word");
    let mut bad_dual=decoded.proof.clone();
    bad_dual.pcs_open.frobenius.values[0][0]+=F128::ONE;
    let mut correct=challenger(chain,DOMAIN);
    assert!(setup.verify(&decoded.commitment,&bad_dual,&mut correct).is_err(),"changed Frobenius dual value");
    let mut bad_anchor=decoded.proof.clone();
    bad_anchor.pcs_open.frobenius.anchor.rounds[0].0+=F128::ONE;
    let mut correct=challenger(chain,DOMAIN);
    assert!(setup.verify(&decoded.commitment,&bad_anchor,&mut correct).is_err(),"changed Frobenius anchor round");
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(R1csProofBundleLigerito::from_bytes(&trailing).is_err());
    let row = format!("{{{}}}", [
        format!("\"schema\":{:?}", "pqgc01b-native-cap-shapes/v25"),
        format!("\"arithmetic\":{:?}", arm),
        format!("\"same_proof_claim_parity\":{}", optimized),
        format!("\"profile\":{:?}", name),
        format!("\"transcript\":{:?}", mode),
        format!("\"m\":{}", setup.m()),
        format!("\"pcs_m\":{}", setup.pcs_params.m),
        format!("\"blocks\":{}", blocks.len()),
        format!("\"proof_bundle_bytes\":{}", bytes.len()),
        format!("\"prove_ms\":{}", prove_ms),
        format!("\"verify_ms\":{}", verify_ms),
        format!("\"verify_us\":{}", verify_us),
        format!("\"median_verify_us\":{}", median_verify_us),
        format!("\"timing_repetitions\":{}", 7),
        format!("\"sorted_verify_us\":{:?}", times),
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
        format!("\"leaf_shapes\":[{leaf_json}]"),
        format!("\"cap_levels\":[{cap_json}]"),
        format!("\"chain_shapes\":[{chain_json}]"),
        format!("\"f128_mul_calls_including_inv\":{}", mul.native_muls),
        format!("\"f128_inv_calls\":{}", mul.invs),
        format!("\"extension_full_calls\":{}",ext_full),
        format!("\"extension_scalar_calls\":{}",ext_scalar),
        format!("\"extension_square_tags\":{}",ext_square),
        format!("\"extension_fixed_tags\":{}",ext_fixed),
        format!("\"extension_generic_calls\":{}",ext_generic),
        format!("\"extension_charged_base_products\":{}",ext_base),
        format!("\"extension_full_before_tail\":{}",ext_full_before),
        format!("\"extension_scalar_before_tail\":{}",ext_scalar_before),
        format!("\"extension_tail_base_products\":{}",ext_tail_base),
        format!("\"remaining_base_products\":{}",remaining_base),
        format!("\"captured_inverse_pairs\":{}",mul.invs),
        format!("\"zero_inverse_inputs\":{}",zero_invs),
        format!("\"reciprocal_mutations_rejected\":{}",mul.invs),
        format!("\"conditional_extension_proxy_bytes_16\":{}",16*(reweighted_ext_ands+hash_ands)),
        format!("\"f128_mul_calls_excluding_inv\":{}", mul.muls_excluding_inv()),
        format!("\"f128_mul_unreduced_calls\":{}", unreduced),
        format!("\"counted_mul_and_proxy\":{}", counted_mul_proxy),
        format!("\"fixed_moore_mul_calls\":{}", fixed),
        format!("\"explicit_frobenius_square_calls\":{}", squares),
        format!("\"unclassified_noninv_mul_calls\":{}", known_nonlinear_products),
        format!("\"conditional_reciprocal_and_proxy\":{}", conditional_reciprocal_proxy),
        format!("\"piop_native_muls\":{}", p),
        format!("\"matrix_discharge_native_muls\":{}", m-p),
        format!("\"matrix_plan_build_us\":{}", plan_build_us),
        format!("\"sequential_certify_us\":{}", sequential_certify_us),
        format!("\"balanced_certify_us\":{}", balanced_certify_us),
        format!("\"dag_calls\":{}", dag_calls),
        format!("\"dag_word_xors\":{}", dag_xors),
        format!("\"dag_install_symbolic_columns\":{}", 32768),
        format!("\"dag_negative_cases\":{}", 4),
        format!("\"tensor_plan_build_us\":{}", tensor_plan_build_us),
        format!("\"tensor_calls\":{}", tensor_calls),
        format!("\"tensor_body_muls\":{}", tensor_muls),
        format!("\"tensor_predicted_muls\":{}", tensor_predicted),
        format!("\"tensor_prefix_mask\":{}", tensor_prefix),
        format!("\"tensor_remaining_order_code\":{}", tensor_order),
        format!("\"assist_eq_calls\":{}",eq_calls),
        format!("\"assist_eq_factors\":{}",eq_factors),
        format!("\"assist_eq_muls\":{}",eq_muls),
        format!("\"assist_dp_layers\":{}",dp_layers),
        format!("\"assist_dp_muls\":{}",dp_muls),
        format!("\"assist_dp_dot_muls\":{}",dp_dot),
        format!("\"rank_calls\":{}",rank_calls),
        format!("\"rank_body_muls\":{}",rank_products),
        format!("\"rank_basis_size\":{}",rank_basis),
        format!("\"rank_coeff_word_xors\":{}",rank_coeff_xors),
        format!("\"rank64_certify_us\":{}",rank_certify_us[0]),
        format!("\"rank256_certify_us\":{}",rank_certify_us[1]),
        format!("\"rank_certified_forms_per_plan\":{}",32768),
        format!("\"rank_negative_cases\":{}",8),
        format!("\"rank_numeric_cases\":{}",4),
        format!("\"lane_contraction_calls\":{}", lane_calls),
        format!("\"lane_words\":{}", lane_words),
        format!("\"lane_rows\":{}", lane_rows),
        format!("\"lane_live_sum\":{}", lane_live),
        format!("\"lane_body_muls\":{}", lane_body),
        format!("\"novel_calls\":{}", novel_calls),
        format!("\"novel_queries\":{}", novel_queries),
        format!("\"novel_map_native_muls\":{}", novel_map),
        format!("\"novel_map_invs\":{}", novel_map_invs),
        format!("\"novel_tail_native_muls\":{}", novel_tail),
        format!("\"novel_total_native_muls\":{}", novel_total),
        format!("\"novel_total_invs\":{}", novel_invs),
        format!("\"matrix_hook_calls\":{}", matrix_calls),
        format!("\"matrix_active_rows\":{}", matrix_rows),
        format!("\"matrix_active_cols\":{}", matrix_cols),
        format!("\"matrix_a_support_groups\":{}", matrix_a),
        format!("\"matrix_b_support_groups\":{}", matrix_b),
        format!("\"matrix_pair_support_groups\":{}", matrix_pairs),
        format!("\"modified_lincheck_vector_rejected\":{}", true),
        format!("\"modified_l0_word_rejected\":{}", true),
        format!("\"modified_dual_value_rejected\":{}", true),
        format!("\"modified_anchor_round_rejected\":{}", true),
        format!("\"conditional_subfield_table_bytes_16\":{}", ((known_nonlinear_products+mul.invs)*837+hash_ands)*16),
        format!("\"pcs_precoeff_native_muls\":{}", c0-m),
        format!("\"pcs_coefficient_native_muls\":{}", c1-c0),
        format!("\"pcs_assist_native_muls\":{}", a-c1),
        format!("\"pcs_inner_tail_native_muls\":{}", mul.native_muls-a),
        format!("\"wrong_domain_rejected\":{}", true),
        format!("\"wrong_cap_rejected\":{}", true),
        format!("\"trailing_byte_rejected\":{}", true),
        format!("\"merkle_kind_coverage\":{}", true),
        format!("\"complete_gate_count\":{}", false),
        format!("\"pq_security_qualified\":{}", false),
    ].join(","));
    println!("PQGC_PROFILE {row}");
    fs::write(receipt_path(&format!("{out_label}.json")), &row).unwrap();
    }
    PQGC_INTERPOLATION.store(false, Relaxed);
    PQGC_EQ_BUTTERFLY.store(false, Relaxed);
    PQGC_MATRIX_MODE.store(0,Relaxed);
    PQGC_RANK_MODE.store(0,Relaxed);
    PQGC_TENSOR_MODE.store(0,Relaxed);
    op_count::PQGC_ASSIST_MODE.store(0,Relaxed);
    op_count::PQGC_ASSIST_MEASURE.store(false,Relaxed);
    op_count::PQGC_LANE_FACTOR.store(false,Relaxed);
    op_count::PQGC_LANE_MEASURE.store(false,Relaxed);
    op_count::PQGC_NOVEL_MODE.store(0,Relaxed);
    op_count::PQGC_NOVEL_MEASURE.store(false,Relaxed);
}
fn check_interpolation() {
    pqgc_warm_interpolation();
    let mut rng = Rng::new(0xC0DE_003B);
    let mut cases = 0usize;
    let mut check = |d: usize, z: F128| {
        let n = 1usize << d;
        let values: Vec<F128> = (0..n).map(|_| F128::new(rng.next_u32() as u64 | ((rng.next_u32() as u64) << 32), rng.next_u32() as u64 | ((rng.next_u32() as u64) << 32))).collect();
        PQGC_INTERPOLATION.store(false, Relaxed);
        let w0 = lagrange_weights_naive(d, z);
        let l0 = lagrange_weights_lambda_naive(d, z);
        let e0 = interpolate_at_z_on_lambda(&values, d, z);
        let c0 = interpolate_at_z_combined(&values, d, z);
        PQGC_INTERPOLATION.store(true, Relaxed);
        op_count::reset();
        let w1 = lagrange_weights_naive(d, z);
        let s = op_count::snapshot();
        assert_eq!(s.native_muls, n.saturating_sub(2) as u64);
        assert_eq!(s.invs, 0);
        op_count::reset();
        let l1 = lagrange_weights_lambda_naive(d, z);
        let s = op_count::snapshot();
        assert_eq!(s.native_muls, n.saturating_sub(2) as u64);
        assert_eq!(s.invs, 0);
        op_count::reset();
        let e1 = interpolate_at_z_on_lambda(&values, d, z);
        let s = op_count::snapshot();
        assert_eq!(s.native_muls, (n-1) as u64);
        assert_eq!(s.invs, 0);
        op_count::reset();
        let c1 = interpolate_at_z_combined(&values, d, z);
        let s = op_count::snapshot();
        assert_eq!(s.native_muls, n as u64);
        assert_eq!(s.invs, 0);
        assert_eq!((w0, l0, e0, c0), (w1, l1, e1, c1), "interpolation parity dimension={d}");
        cases += 1;
    };
    let mut zrng = Rng::new(0xC0DE_00AB);
    for d in 0..=7 {
        for &z in &PHI_8_TABLE[..(2usize << d)] {
            check(d, z);
        }
        for _ in 0..8 {
            let z = F128::new(zrng.next_u32() as u64 | ((zrng.next_u32() as u64) << 32), zrng.next_u32() as u64 | ((zrng.next_u32() as u64) << 32));
            check(d, z);
        }
    }
    PQGC_INTERPOLATION.store(false, Relaxed);
    println!("PQGC_INTERPOLATION_CHECK cases={cases} routines=4");
}

// Independently check scaled equality tensors for both bit orders, including
// zero/one coordinates and seeds. No data-dependent gate pruning.
fn check_butterfly() {
    let mut rng = Rng::new(0xC0DE_004B);
    let mut cases = 0;
    for d in 0..=12usize {
        for t in 0..4 {
            let seed = match t { 0 => F128::ZERO, 1 => F128::ONE, _ => rng.f128() };
            let point: Vec<F128> = (0..d).map(|i| match (i+t)%5 { 0 => F128::ZERO, 1 => F128::ONE, _ => rng.f128() }).collect();
            for order in [IndexOrder::LowToHigh, IndexOrder::HighToLow] {
                PQGC_EQ_BUTTERFLY.store(false, Relaxed);
                op_count::reset();
                let old = eq_table_scaled(&point, F128::ONE, seed, order);
                assert_eq!(op_count::snapshot().native_muls, 2*((1u64<<d)-1));
                PQGC_EQ_BUTTERFLY.store(true, Relaxed);
                op_count::reset();
                let new = eq_table_scaled(&point, F128::ONE, seed, order);
                assert_eq!(op_count::snapshot().native_muls, (1u64<<d)-1);
                assert_eq!(old,new);
                cases+=1;
            }
            let w: Vec<F128> = (0..64).map(|_| rng.f128()).collect();
            PQGC_EQ_BUTTERFLY.store(false, Relaxed);
            let old = flock_core::lincheck::build_quirky_eq_table_from_weights(&w,&point);
            PQGC_EQ_BUTTERFLY.store(true, Relaxed);
            op_count::reset();
            let new = flock_core::lincheck::build_quirky_eq_table_from_weights(&w,&point);
            assert_eq!(op_count::snapshot().native_muls, 64*((1u64<<d)-1));
            assert_eq!(old,new);
            cases+=1;
        }
    }
    PQGC_EQ_BUTTERFLY.store(false, Relaxed);
    println!("PQGC_BUTTERFLY_CHECK cases={cases}");
}
// Straight-line XOR count (no common-subexpression elimination) for the
// universal Moore inverse map on 16,384 input/output bits. Each field-constant
// product is expanded into its 128 basis images. Per output row subtract the
// number of output bits with any incoming contribution.
fn check_moore_map() {
    let minv = flock_core::pcs::ring_switch::moore_inverse();
    assert_eq!(minv.len(),128*128);
    let mut xor_count = 0u64;
    for row in minv.chunks_exact(128) {
        let mut ones = 0u64;
        let mut cover_lo = 0u64;
        let mut cover_hi = 0u64;
        for &c in row {
            let mut x=c;
            for _ in 0..128 {
                ones += u64::from(x.lo.count_ones()+x.hi.count_ones());
                cover_lo |= x.lo;
                cover_hi |= x.hi;
                x=mul_by_x(x);
            }
        }
        xor_count += ones - u64::from(cover_lo.count_ones()+cover_hi.count_ones());
    }
    // Independent linear evaluation via column images on small deterministic
    // variable vectors, compared with the original field multiplication.
    let mut rng = Rng::new(0xC0DE_4D4F);
    for _ in 0..4 {
        let values: Vec<F128> = (0..128).map(|_|rng.f128()).collect();
        for row in minv.chunks_exact(128) {
            let mut refv = F128::ZERO;
            let mut got = F128::ZERO;
            for (&c,&v) in row.iter().zip(&values) {
                refv += c*v;
                let mut col = c;
                for i in 0..128 {
                    let bit = if i<64 {(v.lo>>i)&1} else {(v.hi>>(i-64))&1};
                    if bit!=0 {got += col;}
                    col=mul_by_x(col);
                }
            }
            assert_eq!(refv,got);
        }
    }
    println!("PQGC_MOORE_MAP row_checks=512 fixed_muls_per_map=16384 naive_xors_per_map={xor_count}");
}

fn check_matrix() {
    let mut rng=Rng::new(0xC0DE_007B);
    let mut cases=0;
    PQGC_EQ_BUTTERFLY.store(true,Relaxed);
    for d in 0..=5usize {for t in 0..12usize {
        let l=4usize;let n=l<<d;
        let active=if t%4==0{0}else{(n*(t%4)/4).max(1)};
        let mut ar=vec![Vec::new();n];let mut br=vec![Vec::new();n];
        for i in 0..active{
            if t%3!=0{for j in 0..=i%4{ar[(i%7+3*j)%active].push(i);}}
            if t%5!=0{br[(i%5)%active].push(i);br[(i%7+1)%active].push(i);}
        }
        let a=SparseBinaryMatrix::new(n,n,ar);
        let b=SparseBinaryMatrix::new(n,n,br);
        let pin=if t%3==0{None}else{Some(n-1)};
        let csc=CscCircuit::from_matrices(&a,&b).with_const_pin(pin);
        let seed:Vec<_>=(0..l).map(|_|rng.f128()).collect();
        let z:Vec<_>=(0..l).map(|_|rng.f128()).collect();
        let row:Vec<_>=(0..d).map(|i|if t%3==0&&i%4==0{F128::ZERO}else if t%3==0&&i%4==1{F128::ONE}else{rng.f128()}).collect();
        let col:Vec<_>=(0..d).map(|i|if t%3==0&&i%4==0{F128::ZERO}else if t%3==0&&i%4==1{F128::ONE}else{rng.f128()}).collect();
        let alpha=match t%4{0=>F128::ZERO,1=>F128::ONE,_=>rng.f128()};
        let beta=if t%2==0{None}else{Some(rng.f128())};
        let u=flock_core::lincheck::build_quirky_eq_table_from_weights(&seed,&row);
        let v=flock_core::lincheck::build_quirky_eq_table_from_weights(&z,&col);
        let mut comb=csc.fold_alpha_batched(alpha,&u);
        if let (Some(p),Some(b))=(pin,beta){comb[p]+=b;}
        let reference=comb.iter().zip(&v).fold(F128::ZERO,|acc,(&x,&y)|acc+x*y);
        for mode in [1,2] {
            let got=csc.pqgc_contract(mode,alpha,&seed,&row,&z,&col,beta);
            assert_eq!(got,reference,"mode={mode} dim={d} case={t}");
        }
        cases+=1;
    }}
    PQGC_EQ_BUTTERFLY.store(false,Relaxed);
    println!("PQGC_MATRIX_CHECK cases={cases} arms=2");
}

fn check_lane_factor(){
    let mut rng=Rng::new(0xC0DE_008B);
    let mut cases=0;
    PQGC_EQ_BUTTERFLY.store(true,Relaxed);
    op_count::PQGC_LANE_MEASURE.store(true,Relaxed);
    for d in 0..=4usize{for e in 0..=4usize{for t in 0..4usize{
        let l=1usize<<d;
        let q=(1usize<<e)-usize::from(t==1&&e>0);
        let point:Vec<F256>=(0..d).map(|i|if t==2&&i==0{F256::ZERO}else if t==3&&i==0{F256::ONE}else{F256::new(rng.f128(),rng.f128())}).collect();
        let alpha:Vec<F128>=(0..e).map(|i|if t==2&&i==0{F128::ZERO}else if t==3&&i==0{F128::ONE}else{rng.f128()}).collect();
        let rows:Vec<Vec<F128>>=(0..q).map(|i|{
            let len=if t==1{(i*5+l-1)%(l+1)}else if t==2{0}else{l};
            (0..len).map(|_|rng.f128()).collect()
        }).collect();
        op_count::PQGC_LANE_FACTOR.store(false,Relaxed);
        let old=pqgc_lane_test(&rows,&point,&alpha);
        op_count::PQGC_LANE_FACTOR.store(true,Relaxed);
        let new=pqgc_lane_test(&rows,&point,&alpha);
        assert_eq!(old,new,"lane contraction parity");
        cases+=1;
    }}}
    PQGC_EQ_BUTTERFLY.store(false,Relaxed);
    op_count::PQGC_LANE_FACTOR.store(false,Relaxed);
    op_count::PQGC_LANE_MEASURE.store(false,Relaxed);
    println!("PQGC_LANE_CHECK cases={cases}");
}

fn check_novel(){
    pqgc_warm_novel();
    let mut rng=Rng::new(0xc0de_009b);
    let mut cases=0usize;
    PQGC_EQ_BUTTERFLY.store(true,Relaxed);
    op_count::PQGC_NOVEL_MEASURE.store(true,Relaxed);
    for n in 0..=15usize {
        for t in 0..8usize{
            let r=n.min(t%5);
            let fixed:Vec<F256>=(0..n-r).map(|i|if t==1&&i==0{F256::ZERO}else if t==2&&i==0{F256::ONE}else{F256::new(rng.f128(),rng.f128())}).collect();
            let alpha:Vec<F128>=(0..3).map(|i|if t==3&&i==0{F128::ZERO}else if t==4&&i==0{F128::ONE}else{rng.f128()}).collect();
            let qs=if t==0{Vec::new()}else{vec![0usize,1usize,usize::MAX,1usize<<63,rng.next_u32() as usize]};
            op_count::PQGC_NOVEL_MODE.store(0,Relaxed);
            let reference=pqgc_novel_test(n,&qs,&alpha,&fixed,r);
            for mode in [1u8,2]{
                op_count::PQGC_NOVEL_MODE.store(mode,Relaxed);
                let actual=pqgc_novel_test(n,&qs,&alpha,&fixed,r);
                assert_eq!(reference,actual,"novel residual parity n={n} case={t} mode={mode}");
            }
            cases+=1;
        }
    }
    PQGC_EQ_BUTTERFLY.store(false,Relaxed);
    op_count::PQGC_NOVEL_MODE.store(0,Relaxed);
    op_count::PQGC_NOVEL_MEASURE.store(false,Relaxed);
    println!("PQGC_NOVEL_CHECK cases={cases} arms=2");
}

fn check_tensor_dp(){
    let mut rng=Rng::new(0xc0de_013b);
    let mut cases=0usize;
    for d in 0..=5usize{for l in [1usize,4,8]{for t in 0..8usize{
        let n=l*(1<<d);
        let live:Vec<bool>=(0..n).map(|i|match t{
            0=>false,1=>true,2=>i*1000<n*714,3=>i%3==0,_=>rng.next_u32()%5<3,
        }).collect();
        let seed:Vec<F128>=(0..l).map(|_|rng.f128()).collect();
        let point:Vec<F128>=(0..d).map(|i|if t==4&&i==0{F128::ZERO}else if t==5&&i==0{F128::ONE}else{rng.f128()}).collect();
        let reference=pqgc_sparse_weights(&seed,&point,&live);
        let mut costs=Vec::new();
        for mode in [0u8,1,2]{
            let (actual,cost,baseline,_,_)=pqgc_tensor_test(l,&point,&live,&seed,mode);
            assert_eq!(actual,reference,"fixed tensor mode {mode}");
            if mode==0{assert_eq!(cost,baseline);}
            costs.push(cost);
        }
        assert!(costs[2]<=costs[0]&&costs[2]<=costs[1]);
        cases+=1;
    }}}
    println!("PQGC_TENSOR_CHECK cases={cases} arms=3");
}

fn check_assist(){
    let mut rng=Rng::new(0xc0de_014b);
    let mut cases=0;
    for i in 0..4{for j in 0..4{
        let e:[F128;4]=from_fn(|k|if k==i{F128::ONE}else{F128::ZERO});
        let g:[F128;4]=from_fn(|k|if k==j{F128::ONE}else{F128::ZERO});
        for c in [F128::ZERO,F128::ONE,rng.f128()]{for d in [F128::ZERO,F128::ONE,rng.f128()]{
            let (a,b)=pqgc_boundary_test(&e,&g,c,d);assert_eq!(a,b);cases+=1;
        }}
    }}
    for i in 0..128{
        let e:[F128;4]=from_fn(|_|rng.f128());let g:[F128;4]=from_fn(|_|rng.f128());
        let c=match i%4{0=>F128::ZERO,1=>F128::ONE,_=>rng.f128()};
        let d=match i%5{0=>F128::ZERO,1=>F128::ONE,_=>rng.f128()};
        let (a,b)=pqgc_boundary_test(&e,&g,c,d);assert_eq!(a,b);cases+=1;
    }
    let mut eqcases=0;
    for n in 0..16{for t in 0..8{
        let a:Vec<F128>=(0..n).map(|i|if t==0||i%3==0{F128::ZERO}else if t==1||i%5==0{F128::ONE}else{rng.f128()}).collect();
        let b:Vec<F128>=(0..n).map(|i|if t==2||i%7==0{F128::ZERO}else if t==3||i%11==0{F128::ONE}else{rng.f128()}).collect();
        let (a,b)=pqgc_eq_test(&a,&b);assert_eq!(a,b);eqcases+=1;
    }}
    println!("PQGC_ASSIST_CHECK transition_cases={cases} eq_cases={eqcases}");
}

// Compare shape decomposition with upstream non-root leaf/parent hashing.
// Native compression is the pinned flock-hash implementation; this is
// independent of the JS netlist compiler's constant folding.
fn check_hash_shapes(){
    const IV:[u32;8]=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    fn words(b:&[u8])->[u32;16]{
        assert!(b.len()<=64);let mut buf=[0u8;64];buf[..b.len()].copy_from_slice(b);
        std::array::from_fn(|i|u32::from_le_bytes(buf[4*i..4*i+4].try_into().unwrap()))
    }
    fn cv(v:[u32;16])->[u32;8]{v[..8].try_into().unwrap()}
    fn bytes(v:[u32;8])->[u8;32]{let mut o=[0u8;32];for(i,w)in v.iter().enumerate(){o[4*i..4*i+4].copy_from_slice(&w.to_le_bytes());}o}
    fn parent(a:[u32;8],b:[u32;8])->[u32;8]{
        let mut m=[0u32;16];m[..8].copy_from_slice(&a);m[8..].copy_from_slice(&b);
        cv(flock_hash::blake3_compress(&IV,&m,0,64,4))
    }
    fn leaf(b:&[u8])->[u32;8]{
        let mut stack:Vec<[u32;8]>=Vec::new();
        let chunks=b.len().div_ceil(1024).max(1);
        for c in 0..chunks{
            let p=&b[c*1024..b.len().min((c+1)*1024)];
            let blocks=p.len().div_ceil(64).max(1);let mut v=IV;
            for j in 0..blocks{
                let block=&p[j*64..p.len().min((j+1)*64)];
                let flags=u32::from(j==0)+2*u32::from(j+1==blocks);
                v=cv(flock_hash::blake3_compress(&v,&words(block),c as u64,block.len() as u32,flags));
            }
            let mut done=c+1;
            while done&1==0{v=parent(stack.pop().unwrap(),v);done>>=1;}
            stack.push(v);
        }
        let mut v=stack.pop().unwrap();while let Some(left)=stack.pop(){v=parent(left,v);}v
    }
    // The pinned non-root BLAKE3 API rejects empty subtrees.
    assert!(std::panic::catch_unwind(||flock_merkle::hash_leaf(&[],HashKind::Blake3)).is_err());
    let mut cases=0;
    for n in [1usize,16,31,32,48,63,64,65,96,127,128,192,256,512,1000,1023,1024,1025,1088,2048,2049,3072,4096,8193]{
        for t in 0..3usize{
            let b:Vec<u8>=(0..n).map(|i|match t{0=>0,1=>255,_=>(i.wrapping_mul(73).wrapping_add(19))as u8}).collect();
            assert_eq!(bytes(leaf(&b)),flock_merkle::hash_leaf(&b,HashKind::Blake3));
            cases+=1;
        }
    }
    for t in 0..16u32{
        let a=std::array::from_fn(|i|t.wrapping_mul(0x9e3779b9).wrapping_add(i as u32));
        let b=std::array::from_fn(|i|(!t).rotate_left(i as u32));
        assert_eq!(bytes(parent(a,b)),flock_merkle::hash_pair(&bytes(a),&bytes(b),HashKind::Blake3));
    }
    println!("PQGC_HASH_SHAPE_CHECK leaves={cases} parents=16 empty_rejected=1");
}

fn main() {
    assert!(env::var_os("FLOCK_NO_GRIND").is_none(), "no grinding bypass");
    init_perf_thread_pool();
    check_interpolation();
    check_butterfly();
    check_moore_map();
    check_matrix();
    check_lane_factor();
    check_novel();
    check_tensor_dp();
    check_assist();
    check_hash_shapes();
    fs::create_dir_all(receipt_path("")).unwrap();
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
