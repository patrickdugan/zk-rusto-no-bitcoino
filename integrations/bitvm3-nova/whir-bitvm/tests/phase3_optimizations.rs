//! Phase 3 primitive verification, ExecuteMode == GarbleMode ciphertext parity,
//! and subsystem A/B ablation benchmark against Phase 1/2 baseline and M14 (792,546,673 gates).
use std::{fs, path::PathBuf, time::Instant};

use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, EvaluatedWire, GarbleMode, GarbledWire, GateHasher, S, WireId,
    circuit::{
        CiphertextHandler, CiphertextSource, CircuitBuilder, CircuitInput, CircuitMode,
        EncodeInput, EvaluateMode, ExecuteMode, StreamingMode, StreamingResult,
    },
};
use m12_gates::KOALA;
use m14_circuit::field::{self as f, BITS, Fe, P, mulp, powp};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{KoalaBear as KB, default_koalabear_poseidon2_16, default_koalabear_poseidon2_24};
use p3_symmetric::Permutation;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::json;
use spartan_whir::QuinticExtension as EF;
use whir_bitvm::{
    codec::{FramedProofWords, SpartanWhirVerifierSpec},
    fast_field as ff, poseidon, quintic as q,
    verifier::{ProfiledContext, StatementBinding, verify_spartan_whir, verify_spartan_whir_profiled},
};

const CAP: usize = 1 << 20;
const SEED: u64 = 0x5748_4952_5033_0001;

struct RawBits(Vec<bool>);
impl CircuitInput for RawBits {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.0.len()).map(|_| issue()).collect()
    }
    fn collect_wire_ids(repr: &Vec<WireId>) -> Vec<WireId> {
        repr.clone()
    }
}
impl EncodeInput<ExecuteMode> for RawBits {
    fn encode(&self, w: &Vec<WireId>, mode: &mut ExecuteMode) {
        for (id, &bit) in w.iter().zip(self.0.iter()) {
            mode.feed_wire(*id, bit);
        }
    }
}

struct GIn(usize);
impl CircuitInput for GIn {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.0).map(|_| issue()).collect()
    }
    fn collect_wire_ids(w: &Vec<WireId>) -> Vec<WireId> {
        w.clone()
    }
}
impl<H: GateHasher, CTH: CiphertextHandler> EncodeInput<GarbleMode<H, CTH>> for GIn {
    fn encode(&self, w: &Vec<WireId>, mode: &mut GarbleMode<H, CTH>) {
        for id in w {
            let v = mode.issue_garbled_wire();
            mode.feed_wire(*id, v);
        }
    }
}

struct EIn {
    labels: Vec<GarbledWire>,
    bits: Vec<bool>,
}
impl CircuitInput for EIn {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.bits.len()).map(|_| issue()).collect()
    }
    fn collect_wire_ids(w: &Vec<WireId>) -> Vec<WireId> {
        w.clone()
    }
}
impl<H: GateHasher, SRC: CiphertextSource> EncodeInput<EvaluateMode<H, SRC>> for EIn {
    fn encode(&self, w: &Vec<WireId>, mode: &mut EvaluateMode<H, SRC>) {
        for (i, id) in w.iter().enumerate() {
            mode.feed_wire(*id, EvaluatedWire::new_from_garbled(&self.labels[i], self.bits[i]));
        }
    }
}

struct Discard;
impl CiphertextHandler for Discard {
    type Result = ();
    fn handle(&mut self, _ct: S) {}
    fn finalize(self) {}
}

struct CountTx {
    tx: channel::Sender<S>,
    n: u64,
}
impl CiphertextHandler for CountTx {
    type Result = u64;
    fn handle(&mut self, ct: S) {
        self.n += 1;
        self.tx.send(ct).unwrap();
    }
    fn finalize(self) -> u64 {
        drop(self.tx);
        self.n
    }
}

struct CountRx {
    rx: channel::Receiver<S>,
    n: u64,
}
impl CiphertextSource for CountRx {
    type Result = u64;
    fn recv(&mut self) -> Option<S> {
        let ct = self.rx.recv().ok()?;
        self.n += 1;
        Some(ct)
    }
    fn finalize(self) -> u64 {
        self.n
    }
}

fn to_bits(v: u128, w: usize) -> Vec<bool> {
    (0..w).map(|i| ((v >> i) & 1) == 1).collect()
}

fn from_bits(bs: &[bool]) -> u128 {
    bs.iter()
        .enumerate()
        .fold(0u128, |a, (i, &b)| a | ((b as u128) << i))
}

fn exec<F>(bits: &[bool], build: F) -> (Vec<bool>, u64)
where
    F: Fn(&mut StreamingMode<ExecuteMode>, &[WireId]) -> Vec<WireId>,
{
    let res: StreamingResult<ExecuteMode, RawBits, Vec<bool>> =
        CircuitBuilder::streaming_execute(RawBits(bits.to_vec()), CAP, |c, w| build(c, w));
    (res.output_value, res.gate_count.nonfree_gate_count())
}

/// Garble + evaluate a circuit and verify BOTH output bit correctness AND exact ExecuteMode == ct parity!
fn exec_and_garble_check<FG, FE, FX>(
    bits: &[bool],
    exec_fn: FX,
    garb_fn: FG,
    eval_fn: FE,
) -> (Vec<bool>, u64)
where
    FX: Fn(&mut StreamingMode<ExecuteMode>, &[WireId]) -> Vec<WireId>,
    FG: Fn(&mut StreamingMode<GarbleMode<AesCcrGateHasher, CountTx>>, &[WireId]) -> Vec<WireId>
        + Send,
    FE: Fn(&mut StreamingMode<EvaluateMode<AesCcrGateHasher, CountRx>>, &[WireId]) -> Vec<WireId>
        + Send,
{
    let (out_exec, nf_exec) = exec(bits, exec_fn);
    let n = bits.len();
    let pre: StreamingResult<GarbleMode<AesCcrGateHasher, Discard>, _, Vec<GarbledWire>> =
        CircuitBuilder::streaming_garbling(GIn(n), 1 << 16, SEED, Discard, |_c, w| vec![w[0]]);
    let labels = pre.input_wire_values.clone();
    let t_label = pre.true_wire_constant.select(true).to_u128();
    let f_label = pre.false_wire_constant.select(false).to_u128();

    let (tx, rx) = channel::bounded::<S>(1 << 16);
    let bits_v = bits.to_vec();
    let (out_eval, ct_sent) = std::thread::scope(|s| {
        let g_h = s.spawn(move || {
            let g: StreamingResult<GarbleMode<AesCcrGateHasher, CountTx>, _, Vec<GarbledWire>> =
                CircuitBuilder::streaming_garbling(
                    GIn(n),
                    CAP,
                    SEED,
                    CountTx { tx, n: 0 },
                    |c, w| garb_fn(c, w),
                );
            (g.output_value, g.ciphertext_handler_result)
        });
        let e_h = s.spawn(move || {
            let mut rng = ChaCha20Rng::seed_from_u64(SEED);
            let hasher = AesCcrGateHasher::from_rng(&mut rng);
            let e: StreamingResult<EvaluateMode<AesCcrGateHasher, CountRx>, _, Vec<EvaluatedWire>> =
                CircuitBuilder::streaming_evaluation(
                    EIn {
                        labels,
                        bits: bits_v,
                    },
                    CAP,
                    t_label,
                    f_label,
                    hasher,
                    CountRx { rx, n: 0 },
                    |c, w| eval_fn(c, w),
                );
            e.output_value
        });
        let (g_out, ct) = g_h.join().unwrap();
        let e_out = e_h.join().unwrap();
        let dec: Vec<bool> = g_out
            .iter()
            .zip(e_out.iter())
            .map(|(gw, ew)| {
                if ew.active_label == gw.select(true) {
                    true
                } else if ew.active_label == gw.select(false) {
                    false
                } else {
                    panic!("evaluated wire label matched neither garbler true nor false!");
                }
            })
            .collect();
        (dec, ct)
    });
    assert_eq!(out_exec, out_eval, "Garbled evaluation disagreed with ExecuteMode!");
    assert_eq!(
        nf_exec, ct_sent,
        "ExecuteMode nonfree ({nf_exec}) != GarbleMode ciphertexts ({ct_sent})!"
    );
    (out_exec, nf_exec)
}

#[test]
fn phase3_fast_field_correctness_and_ablation() {
    // 1. Test mul31, square31, reduce62_to_u31, reduce62_canonical, reduce_small_to_u31, reduce_wide_canonical
    let corner_u31: &[u32] = &[
        0,
        1,
        2,
        3,
        127,
        255,
        0x00ff_ffff,
        0x0100_0000,
        P / 2,
        P - 2,
        P - 1,
        0x7fff_ffff, // semi-canonical max!
    ];
    for &a in corner_u31 {
        let ba = to_bits(a as u128, BITS);
        let (out_sq, _) = exec(&ba, |c, w| ff::square_raw31(c, w));
        assert_eq!(from_bits(&out_sq), (a as u128) * (a as u128), "square_raw31({a})");

        let (out_cube, _) = exec(&ba, |c, w| ff::cube_u31(c, w));
        let cv = from_bits(&out_cube) as u32;
        assert!(cv < (1u32 << 31));
        assert_eq!(cv % P, mulp(mulp(a % P, a % P), a % P), "cube_u31({a})");

        for &b in &[0u32, 1, P - 1, 0x7fff_ffff, 0x1234_5678] {
            let mut bits = ba.clone();
            bits.extend(to_bits(b as u128, BITS));
            let (out_m, _) = exec(&bits, |c, w| ff::mul_raw31(c, &w[..BITS], &w[BITS..]));
            assert_eq!(from_bits(&out_m), (a as u128) * (b as u128), "mul_raw31({a},{b})");
        }
    }

    // Extreme 62-bit inputs including (2^31-1)^2 and 2^62 - 1!
    let corner_u62: &[u64] = &[
        0,
        1,
        P as u64 - 1,
        P as u64,
        P as u64 + 1,
        (1u64 << 31) - 1,
        1u64 << 31,
        (P as u64 - 1) * (P as u64 - 1),
        ((1u64 << 31) - 1) * ((1u64 << 31) - 1),
        (1u64 << 62) - 1,
        0x3f00_ffff_ffff_ffff,
        0x3fff_ffff_0000_0000,
        0x2a5a_5a5a_5a5a_5a5a,
    ];
    for &x in corner_u62 {
        let bx = to_bits(x as u128, 62);
        let (out_u31, _) = exec(&bx, |c, w| ff::reduce62_to_u31(c, w));
        let u31 = from_bits(&out_u31) as u32;
        assert!(u31 < (1u32 << 31));
        assert_eq!(u31 % P, (x % P as u64) as u32, "reduce62_to_u31({x:#x})");

        let (out_can, _) = exec(&bx, |c, w| ff::reduce62_canonical(c, w).0);
        let can = from_bits(&out_can) as u32;
        assert!(can < P, "reduce62_canonical({x:#x}) not < P: {can}");
        assert_eq!(can, (x % P as u64) as u32, "reduce62_canonical({x:#x})");
    }

    // Extreme 38-bit inputs for reduce_small_to_u31 & 69-bit inputs for reduce_wide_canonical
    for &x in &[
        0u128,
        1,
        P as u128,
        (1u128 << 31) - 1,
        1u128 << 31,
        (1u128 << 38) - 1,
        127 * (P as u128),
    ] {
        let bx = to_bits(x, 38);
        let (out, _) = exec(&bx, |c, w| ff::reduce_small_canonical(c, w).0);
        assert_eq!(from_bits(&out), x % P as u128, "reduce_small({x:#x})");
    }
    for &x in &[
        0u128,
        (1u128 << 62) - 1,
        1u128 << 62,
        (1u128 << 66) - 1,
        (1u128 << 69) - 1,
        10u128 * (P as u128) * (P as u128),
    ] {
        let bx = to_bits(x, 69);
        let (out, _) = exec(&bx, |c, w| ff::reduce_wide_canonical(c, w).0);
        assert_eq!(from_bits(&out), x % P as u128, "reduce_wide({x:#x})");
    }

    // Exhaustive k = 1..=24 test of div_pow2_u31 on both canonical and semi-canonical inputs!
    let inv2 = (P + 1) / 2;
    for k in 1..=24 {
        let inv2k = powp(inv2, k as u64);
        for &a in &[0u32, 1, 2, (1u32 << k.min(20)) - 1, P - 1, 0x7fff_ffff, 0x5432_10ab % P] {
            let ba = to_bits(a as u128, BITS);
            let (out, _) = exec(&ba, |c, w| ff::div_pow2_u31(c, w, k));
            let y = from_bits(&out) as u32;
            if a < P {
                assert!(y < P, "div_pow2(k={k}, a={a}) output {y} >= P!");
            } else {
                assert!(y < (1u32 << 31));
            }
            assert_eq!(y % P, mulp(a % P, inv2k), "div_pow2(k={k}, a={a})");
        }
    }

    // Verify GarbleMode == ExecuteMode parity AND measure exact gate counts on every primitive!
    let sample_ab: Vec<bool> = [0x1234_5678u32 % P, 0x7654_3210u32 % P]
        .iter()
        .flat_map(|&v| to_bits(v as u128, BITS))
        .collect();
    let sample_a = to_bits((0x1234_5678u32 % P) as u128, BITS);
    let sample_62 = to_bits(0x2a5a_5a5a_5a5a_5a5au128, 62);

    let (_, nf_mul31_m12) = exec(&sample_ab, |c, w| KOALA.mul31(c, &w[..BITS], &w[BITS..]));
    let (_, nf_mul31_dadda) = exec(&sample_ab, |c, w| ff::mul_dadda(c, &w[..BITS], &w[BITS..]));
    let (_, nf_mul31_karat) = exec_and_garble_check(
        &sample_ab,
        |c, w| ff::mul_karatsuba_dadda(c, &w[..BITS], &w[BITS..]),
        |c, w| ff::mul_karatsuba_dadda(c, &w[..BITS], &w[BITS..]),
        |c, w| ff::mul_karatsuba_dadda(c, &w[..BITS], &w[BITS..]),
    );
    let (_, nf_sq31_dadda) = exec(&sample_a, |c, w| ff::square_dadda(c, w));
    let (_, nf_sq31_karat) = exec_and_garble_check(
        &sample_a,
        |c, w| ff::square_karatsuba_dadda(c, w),
        |c, w| ff::square_karatsuba_dadda(c, w),
        |c, w| ff::square_karatsuba_dadda(c, w),
    );
    let (_, nf_red62_barrett) = exec(&sample_62, |c, w| KOALA.reduce62(c, w));
    let (_, nf_red62_u31) = exec_and_garble_check(
        &sample_62,
        |c, w| ff::reduce62_to_u31(c, w),
        |c, w| ff::reduce62_to_u31(c, w),
        |c, w| ff::reduce62_to_u31(c, w),
    );
    let (_, nf_red62_can) = exec_and_garble_check(
        &sample_62,
        |c, w| ff::reduce62_canonical(c, w).0,
        |c, w| ff::reduce62_canonical(c, w).0,
        |c, w| ff::reduce62_canonical(c, w).0,
    );
    let (_, nf_cube_old) = exec(&sample_a, |c, w| {
        let a = Fe::from_wires(w);
        let sq = f::square(c, &a);
        f::mul(c, &sq, &a).0
    });
    let (_, nf_cube_new) = exec_and_garble_check(
        &sample_a,
        |c, w| ff::cube_u31(c, w),
        |c, w| ff::cube_u31(c, w),
        |c, w| ff::cube_u31(c, w),
    );
    let (_, nf_sub_old) = exec(&sample_ab, |c, w| {
        f::sub(c, &Fe::from_wires(&w[..BITS]), &Fe::from_wires(&w[BITS..])).0
    });
    let (_, nf_sub_new) = exec_and_garble_check(
        &sample_ab,
        |c, w| ff::sub_mod(c, &Fe::from_wires(&w[..BITS]), &Fe::from_wires(&w[BITS..])).0,
        |c, w| ff::sub_mod(c, &Fe::from_wires(&w[..BITS]), &Fe::from_wires(&w[BITS..])).0,
        |c, w| ff::sub_mod(c, &Fe::from_wires(&w[..BITS]), &Fe::from_wires(&w[BITS..])).0,
    );
    let (_, nf_div256_old) = exec(&sample_a, |c, w| {
        f::mul_const(c, &Fe::from_wires(w), powp(inv2, 8)).0
    });
    let (_, nf_div256_new) = exec_and_garble_check(
        &sample_a,
        |c, w| ff::div_pow2_u31(c, w, 8),
        |c, w| ff::div_pow2_u31(c, w, 8),
        |c, w| ff::div_pow2_u31(c, w, 8),
    );

    // Quintic mul (25-prod, Phase 1 15-prod, Phase 3 lazy 15-prod) & dedicated quintic square!
    let qa = [1234567u32, 89101112, 314159265, 271828182, P - 7];
    let qb = [9876543u32, 55555555, 111111111, P - 1, 42];
    let q_bits: Vec<bool> = qa
        .iter()
        .chain(qb.iter())
        .flat_map(|&v| to_bits(v as u128, BITS))
        .collect();
    let qa_bits: Vec<bool> = qa.iter().flat_map(|&v| to_bits(v as u128, BITS)).collect();
    let ef_a = EF::from_basis_coefficients_fn(|i| KB::from_u32(qa[i]));
    let ef_b = EF::from_basis_coefficients_fn(|i| KB::from_u32(qb[i]));
    let want_mul: [u32; 5] = {
        let prod = ef_a * ef_b;
        let s = <EF as BasedVectorSpace<KB>>::as_basis_coefficients_slice(&prod);
        std::array::from_fn(|i| s[i].as_canonical_u32())
    };
    let want_sq: [u32; 5] = {
        let sq = ef_a * ef_a;
        let s = <EF as BasedVectorSpace<KB>>::as_basis_coefficients_slice(&sq);
        std::array::from_fn(|i| s[i].as_canonical_u32())
    };
    let read_q = |bs: &[bool]| -> [u32; 5] {
        std::array::from_fn(|i| from_bits(&bs[i * BITS..(i + 1) * BITS]) as u32)
    };
    let build_q = |w: &[WireId], off: usize| -> q::Q {
        q::Q(std::array::from_fn(|i| {
            Fe::from_wires(&w[(off + i) * BITS..(off + i + 1) * BITS])
        }))
    };

    let (_, nf_q_25) = exec(&q_bits, |c, w| {
        q::mul_school(c, &build_q(w, 0), &build_q(w, 5))
            .0
            .into_iter()
            .flat_map(|x| x.0)
            .collect()
    });
    let (_, nf_q_15_base) = exec(&q_bits, |c, w| {
        q::mul_baseline_15(c, &build_q(w, 0), &build_q(w, 5))
            .0
            .into_iter()
            .flat_map(|x| x.0)
            .collect()
    });
    let (out_q_mul, nf_q_15_lazy) = exec_and_garble_check(
        &q_bits,
        |c, w| {
            q::mul(c, &build_q(w, 0), &build_q(w, 5))
                .0
                .into_iter()
                .flat_map(|x| x.0)
                .collect()
        },
        |c, w| {
            q::mul(c, &build_q(w, 0), &build_q(w, 5))
                .0
                .into_iter()
                .flat_map(|x| x.0)
                .collect()
        },
        |c, w| {
            q::mul(c, &build_q(w, 0), &build_q(w, 5))
                .0
                .into_iter()
                .flat_map(|x| x.0)
                .collect()
        },
    );
    assert_eq!(read_q(&out_q_mul), want_mul, "Phase 3 quintic::mul mismatch!");

    let (out_q_sq, nf_q_sq) = exec_and_garble_check(
        &qa_bits,
        |c, w| {
            q::square(c, &build_q(w, 0))
                .0
                .into_iter()
                .flat_map(|x| x.0)
                .collect()
        },
        |c, w| {
            q::square(c, &build_q(w, 0))
                .0
                .into_iter()
                .flat_map(|x| x.0)
                .collect()
        },
        |c, w| {
            q::square(c, &build_q(w, 0))
                .0
                .into_iter()
                .flat_map(|x| x.0)
                .collect()
        },
    );
    assert_eq!(read_q(&out_q_sq), want_sq, "Phase 3 quintic::square mismatch!");

    // Poseidon2 width 16 & width 24 exact match vs Plonky3 + GarbleMode parity!
    let p16_in: [u32; 16] = std::array::from_fn(|i| ((i as u32 + 1) * 123456789) % P);
    let mut p16_ref = p16_in.map(KB::from_u32);
    default_koalabear_poseidon2_16().permute_mut(&mut p16_ref);
    let p16_want: Vec<u32> = p16_ref.iter().map(|x| x.as_canonical_u32()).collect();
    let p16_bits: Vec<bool> = p16_in.iter().flat_map(|&v| to_bits(v as u128, BITS)).collect();

    let (_, nf_p16_old) = exec(&p16_bits, |c, w| {
        let mut st: Vec<Fe> = (0..16)
            .map(|i| Fe::from_wires(&w[i * BITS..(i + 1) * BITS]))
            .collect();
        poseidon::permute_baseline(c, &mut st);
        st.into_iter().flat_map(|x| x.0).collect()
    });
    let (out_p16, nf_p16_new) = exec_and_garble_check(
        &p16_bits,
        |c, w| {
            let mut st: Vec<Fe> = (0..16)
                .map(|i| Fe::from_wires(&w[i * BITS..(i + 1) * BITS]))
                .collect();
            poseidon::permute(c, &mut st);
            st.into_iter().flat_map(|x| x.0).collect()
        },
        |c, w| {
            let mut st: Vec<Fe> = (0..16)
                .map(|i| Fe::from_wires(&w[i * BITS..(i + 1) * BITS]))
                .collect();
            poseidon::permute(c, &mut st);
            st.into_iter().flat_map(|x| x.0).collect()
        },
        |c, w| {
            let mut st: Vec<Fe> = (0..16)
                .map(|i| Fe::from_wires(&w[i * BITS..(i + 1) * BITS]))
                .collect();
            poseidon::permute(c, &mut st);
            st.into_iter().flat_map(|x| x.0).collect()
        },
    );
    let p16_got: Vec<u32> = (0..16)
        .map(|i| from_bits(&out_p16[i * BITS..(i + 1) * BITS]) as u32)
        .collect();
    assert_eq!(p16_got, p16_want, "Phase 3 Poseidon2-16 mismatch vs Plonky3!");

    let p24_in: [u32; 24] = std::array::from_fn(|i| ((i as u32 + 7) * 987654321) % P);
    let mut p24_ref = p24_in.map(KB::from_u32);
    default_koalabear_poseidon2_24().permute_mut(&mut p24_ref);
    let p24_want: Vec<u32> = p24_ref.iter().map(|x| x.as_canonical_u32()).collect();
    let p24_bits: Vec<bool> = p24_in.iter().flat_map(|&v| to_bits(v as u128, BITS)).collect();

    let (_, nf_p24_old) = exec(&p24_bits, |c, w| {
        let mut st: Vec<Fe> = (0..24)
            .map(|i| Fe::from_wires(&w[i * BITS..(i + 1) * BITS]))
            .collect();
        poseidon::permute_baseline(c, &mut st);
        st.into_iter().flat_map(|x| x.0).collect()
    });
    let (out_p24, nf_p24_new) = exec_and_garble_check(
        &p24_bits,
        |c, w| {
            let mut st: Vec<Fe> = (0..24)
                .map(|i| Fe::from_wires(&w[i * BITS..(i + 1) * BITS]))
                .collect();
            poseidon::permute(c, &mut st);
            st.into_iter().flat_map(|x| x.0).collect()
        },
        |c, w| {
            let mut st: Vec<Fe> = (0..24)
                .map(|i| Fe::from_wires(&w[i * BITS..(i + 1) * BITS]))
                .collect();
            poseidon::permute(c, &mut st);
            st.into_iter().flat_map(|x| x.0).collect()
        },
        |c, w| {
            let mut st: Vec<Fe> = (0..24)
                .map(|i| Fe::from_wires(&w[i * BITS..(i + 1) * BITS]))
                .collect();
            poseidon::permute(c, &mut st);
            st.into_iter().flat_map(|x| x.0).collect()
        },
    );
    let p24_got: Vec<u32> = (0..24)
        .map(|i| from_bits(&out_p24[i * BITS..(i + 1) * BITS]) as u32)
        .collect();
    assert_eq!(p24_got, p24_want, "Phase 3 Poseidon2-24 mismatch vs Plonky3!");

    println!("\n=== PHASE 3 PRIMITIVE ABLATION (non-free AND gates, 1:1 GarbleMode parity) ===");
    println!("  mul31:       M12={nf_mul31_m12:>6} | Dadda={nf_mul31_dadda:>6} | Karatsuba+Dadda={nf_mul31_karat:>6}");
    println!("  square31:    M12={nf_mul31_m12:>6} | Dadda={nf_sq31_dadda:>6} | Karatsuba+Dadda={nf_sq31_karat:>6}");
    println!("  reduce62:    Barrett={nf_red62_barrett:>4} | Solinas_u31={nf_red62_u31:>4} | Solinas_can={nf_red62_can:>4}");
    println!("  cube(x^3):   Phase1={nf_cube_old:>5} | Phase3_u31={nf_cube_new:>5} ({:+.1}%)", (nf_cube_new as f64 / nf_cube_old as f64 - 1.0) * 100.0);
    println!("  sub_mod:     Phase1={nf_sub_old:>5} | Phase3={nf_sub_new:>5}");
    println!("  div_2^8:     Phase1={nf_div256_old:>5} | Phase3_zero_red={nf_div256_new:>5}");
    println!("  quintic::mul 25-prod={nf_q_25:>6} | P1_15={nf_q_15_base:>6} | P3_lazy15={nf_q_15_lazy:>6}");
    println!("  quintic::sq  P1_15={nf_q_15_base:>6} | P3_sq15={nf_q_sq:>6}");
    println!("  poseidon16:  P1={nf_p16_old:>7} | P3={nf_p16_new:>7} ({:+.1}%)", (nf_p16_new as f64 / nf_p16_old as f64 - 1.0) * 100.0);
    println!("  poseidon24:  P1={nf_p24_old:>7} | P3={nf_p24_new:>7} ({:+.1}%)", (nf_p24_new as f64 / nf_p24_old as f64 - 1.0) * 100.0);

    // Now benchmark the FULL pinned Control Verifier (DynamicInput + Pinned) from saved fixtures!
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ctrl_dir = crate_dir.join("fixtures").join("control");
    let spec: SpartanWhirVerifierSpec =
        serde_json::from_str(&fs::read_to_string(ctrl_dir.join("control_spec.json")).unwrap())
            .unwrap();
    let stmt_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(ctrl_dir.join("control_statement.json")).unwrap())
            .unwrap();
    let raw_bytes = fs::read(ctrl_dir.join("control_proof.lvsw.bin")).unwrap();
    let raw_words: Vec<u32> = raw_bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let pis: Vec<u32> = stmt_json["public_inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u32)
        .collect();
    let dig: [u32; 8] = std::array::from_fn(|i| stmt_json["statement_digest"][i].as_u64().unwrap() as u32);

    let framed = FramedProofWords::from_lvsw_words(&spec, &raw_words);
    let dyn_bits = framed.to_input_bits(Some(&pis), Some(&dig));
    let pin_bits = framed.to_input_bits(None, None);
    let pinned_binding = StatementBinding::Pinned {
        public_inputs: pis.clone(),
        statement_digest: Some(dig),
    };

    let t_dyn = Instant::now();
    let stages_cell = std::cell::RefCell::new(Vec::new());
    let totals_cell = std::cell::RefCell::new((0u64, 0u64));
    let (dyn_out, dyn_nf) = exec(&dyn_bits, |ctx, w| {
        let mut prof = ProfiledContext::new(ctx);
        let ok = verify_spartan_whir_profiled(&mut prof, &spec, &StatementBinding::DynamicInput, w);
        *totals_cell.borrow_mut() = (prof.nonfree, prof.free);
        *stages_cell.borrow_mut() = prof.stages;
        vec![ok]
    });
    let dyn_secs = t_dyn.elapsed().as_secs_f64();
    assert!(dyn_out[0], "Phase 3 optimized control verifier MUST accept!");
    let (_, dyn_fr) = *totals_cell.borrow();
    let dyn_stages = stages_cell.into_inner();

    let (pin_out, pin_nf) = exec(&pin_bits, |ctx, w| {
        vec![verify_spartan_whir(ctx, &spec, &pinned_binding, w)]
    });
    assert!(pin_out[0], "Phase 3 pinned control verifier MUST accept!");

    // Garbled verification parity check on the full Phase 3 optimized control verifier!
    let t_garb = Instant::now();
    let (g_out, g_ct) = exec_and_garble_check(
        &dyn_bits,
        |c, w| vec![verify_spartan_whir(c, &spec, &StatementBinding::DynamicInput, w)],
        |c, w| vec![verify_spartan_whir(c, &spec, &StatementBinding::DynamicInput, w)],
        |c, w| vec![verify_spartan_whir(c, &spec, &StatementBinding::DynamicInput, w)],
    );
    let garb_secs = t_garb.elapsed().as_secs_f64();
    assert!(g_out[0]);
    assert_eq!(g_ct, dyn_nf);

    println!(
        "\n=== PHASE 3 FULL CONTROL VERIFIER ===\nDynamicInput: {dyn_nf} nonfree ({:.2}% of M14 792.5M, {:.2}x smaller than M14, {:.2}x smaller than Phase 2 113.6M!), free={dyn_fr}, exec={dyn_secs:.2}s, garble+eval={garb_secs:.2}s",
        (dyn_nf as f64 / 792_546_673.0) * 100.0,
        792_546_673.0 / dyn_nf as f64,
        113_589_358.0 / dyn_nf as f64
    );
    println!(
        "Pinned:       {pin_nf} nonfree ({:.2}% of M14, {:.2}x smaller than M14!)",
        (pin_nf as f64 / 792_546_673.0) * 100.0,
        792_546_673.0 / pin_nf as f64
    );
    for st in &dyn_stages {
        let pct = (st.nonfree_gates as f64 / dyn_nf as f64) * 100.0;
        println!(
            "  {:36} {:>12} nonfree ({:5.2}%) | {:>12} free",
            st.stage, st.nonfree_gates, pct, st.free_gates
        );
    }

    let receipt = json!({
        "phase": "phase3_aggressive_optimization",
        "baseline_m14_nonfree_gates": 792_546_673u64,
        "phase2_control_dynamic_nonfree": 113_589_358u64,
        "phase3_control_dynamic_nonfree": dyn_nf,
        "phase3_control_dynamic_free": dyn_fr,
        "phase3_control_dynamic_garbled_ct": g_ct,
        "phase3_control_pinned_nonfree": pin_nf,
        "speedup_vs_phase2_dynamic": 113_589_358.0 / dyn_nf as f64,
        "speedup_vs_m14_dynamic": 792_546_673.0 / dyn_nf as f64,
        "speedup_vs_m14_pinned": 792_546_673.0 / pin_nf as f64,
        "primitives": {
            "mul31_m12": nf_mul31_m12,
            "mul31_dadda": nf_mul31_dadda,
            "mul31_karatsuba_dadda": nf_mul31_karat,
            "square31_dadda": nf_sq31_dadda,
            "square31_karatsuba_dadda": nf_sq31_karat,
            "reduce62_barrett": nf_red62_barrett,
            "reduce62_solinas_u31": nf_red62_u31,
            "reduce62_solinas_canonical": nf_red62_can,
            "cube_phase1": nf_cube_old,
            "cube_phase3_u31": nf_cube_new,
            "sub_mod_phase1": nf_sub_old,
            "sub_mod_phase3": nf_sub_new,
            "div_pow2_8_phase1": nf_div256_old,
            "div_pow2_8_phase3": nf_div256_new,
            "quintic_mul_25prod": nf_q_25,
            "quintic_mul_phase1_15prod": nf_q_15_base,
            "quintic_mul_phase3_lazy15": nf_q_15_lazy,
            "quintic_square_phase3_lazy15": nf_q_sq,
            "poseidon2_w16_phase1": nf_p16_old,
            "poseidon2_w16_phase3": nf_p16_new,
            "poseidon2_w24_phase1": nf_p24_old,
            "poseidon2_w24_phase3": nf_p24_new,
        },
        "subsystem_breakdown_dynamic": dyn_stages,
        "timing_seconds": {
            "execute_dynamic": dyn_secs,
            "garble_and_evaluate_dynamic": garb_secs,
        },
    });
    fs::write(
        crate_dir.join("receipts").join("phase3_optimizations.json"),
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .unwrap();
}
