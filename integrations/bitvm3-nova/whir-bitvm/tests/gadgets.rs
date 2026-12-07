use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, CircuitContext, EvaluatedWire, GarbleMode, GarbledWire, GateHasher, S,
    WireId,
    circuit::{
        CiphertextHandler, CiphertextSource, CircuitBuilder, CircuitInput, CircuitMode,
        EncodeInput, EvaluateMode, ExecuteMode, StreamingMode, StreamingResult,
    },
};
use m12_gates::W;
use m14_circuit::field::{self as f, Fe, P};
use p3_challenger::{
    CanFinalizeDigest, CanObserve, CanSample, CanSampleUniformBits, DuplexChallenger,
    GrindingChallenger,
};
use p3_field::{
    BasedVectorSpace, PrimeCharacteristicRing, PrimeField32, UniformSamplingField,
    extension::QuinticTrinomialExtensionField,
};
use p3_koala_bear::{
    KoalaBear as KB, default_koalabear_poseidon2_16, default_koalabear_poseidon2_24,
};
use p3_symmetric::{
    CryptographicHasher, PaddingFreeSponge, Permutation, PseudoCompressionFunction,
    TruncatedPermutation,
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaChaRng;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use whir_bitvm::{
    poseidon,
    quintic::{self as q, Q},
    sumcheck,
};

type EF = QuinticTrinomialExtensionField<KB>;

const CAP: usize = 1 << 22;
const GARBLE_SEED: u64 = 0x7768_6972_7072_6570;

struct Plain(Vec<bool>);
impl CircuitInput for Plain {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
        (0..self.0.len()).map(|_| issue()).collect()
    }
    fn collect_wire_ids(w: &Self::WireRepr) -> Vec<WireId> {
        w.clone()
    }
}
impl EncodeInput<ExecuteMode> for Plain {
    fn encode(&self, w: &Self::WireRepr, mode: &mut ExecuteMode) {
        for (id, v) in w.iter().zip(&self.0) {
            mode.feed_wire(*id, *v);
        }
    }
}

struct GIn(usize);
impl CircuitInput for GIn {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
        (0..self.0).map(|_| issue()).collect()
    }
    fn collect_wire_ids(w: &Self::WireRepr) -> Vec<WireId> {
        w.clone()
    }
}
impl<H: GateHasher, CTH: CiphertextHandler> EncodeInput<GarbleMode<H, CTH>> for GIn {
    fn encode(&self, w: &Self::WireRepr, mode: &mut GarbleMode<H, CTH>) {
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
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
        (0..self.bits.len()).map(|_| issue()).collect()
    }
    fn collect_wire_ids(w: &Self::WireRepr) -> Vec<WireId> {
        w.clone()
    }
}
impl<H: GateHasher, SRC: CiphertextSource> EncodeInput<EvaluateMode<H, SRC>> for EIn {
    fn encode(&self, w: &Self::WireRepr, mode: &mut EvaluateMode<H, SRC>) {
        for (i, id) in w.iter().enumerate() {
            mode.feed_wire(*id, EvaluatedWire::new_from_garbled(&self.labels[i], self.bits[i]));
        }
    }
}

struct Count(u64);
impl CiphertextHandler for Count {
    type Result = u64;
    fn handle(&mut self, _ct: S) {
        self.0 += 1;
    }
    fn finalize(self) -> u64 {
        self.0
    }
}

struct Discard;
impl CiphertextHandler for Discard {
    type Result = ();
    fn handle(&mut self, _ct: S) {}
    fn finalize(self) {}
}

fn bits(x: &[u32]) -> Vec<bool> {
    x.iter()
        .flat_map(|&x| (0..31).map(move |i| (x >> i) & 1 == 1))
        .collect()
}

fn decode(x: &[bool]) -> Vec<u32> {
    x.chunks_exact(31)
        .map(|s| s.iter().enumerate().map(|(i, &b)| (b as u32) << i).sum())
        .collect()
}

fn native(x: [u32; 5]) -> EF {
    EF::new(x.map(KB::from_u32))
}

fn coeff(x: EF) -> Vec<u32> {
    <EF as BasedVectorSpace<KB>>::as_basis_coefficients_slice(&x)
        .iter()
        .map(|x| x.as_canonical_u32())
        .collect()
}

/// Run in ExecuteMode, count ciphertexts in GarbleMode, and verify streaming GarbleMode+EvaluateMode
/// produces labels matching every ExecuteMode output bit.
fn exec_and_garble<F1, F2, F3>(
    input_bits: Vec<bool>,
    build_exec: F1,
    build_garble: F2,
    build_eval: F3,
) -> (Vec<bool>, u64, u64)
where
    F1: Fn(&mut StreamingMode<ExecuteMode>, &Vec<WireId>) -> Vec<WireId>,
    F2: Fn(
            &mut StreamingMode<GarbleMode<AesCcrGateHasher, channel::Sender<S>>>,
            &Vec<WireId>,
        ) -> Vec<WireId>
        + Send
        + Sync,
    F3: Fn(
            &mut StreamingMode<EvaluateMode<AesCcrGateHasher, channel::Receiver<S>>>,
            &Vec<WireId>,
        ) -> Vec<WireId>
        + Send
        + Sync,
{
    let n = input_bits.len();
    let exec_res: StreamingResult<ExecuteMode, _, Vec<bool>> =
        CircuitBuilder::streaming_execute(Plain(input_bits.clone()), CAP, build_exec);
    let exec_gates = exec_res.gate_count.nonfree_gate_count();

    let pre: StreamingResult<GarbleMode<AesCcrGateHasher, Discard>, _, Vec<GarbledWire>> =
        CircuitBuilder::streaming_garbling(GIn(n), 1 << 18, GARBLE_SEED, Discard, |_c, w| {
            if w.is_empty() { vec![] } else { vec![w[0]] }
        });
    let labels = pre.input_wire_values.clone();
    let t_label = pre.true_wire_constant.select(true).to_u128();
    let f_label = pre.false_wire_constant.select(false).to_u128();

    let (tx, rx) = channel::bounded::<S>(1 << 18);
    let (garbled_outs, eval_outs, ct_count) = std::thread::scope(|s| {
        let g_handle = s.spawn(|| {
            let g: StreamingResult<GarbleMode<AesCcrGateHasher, _>, _, Vec<GarbledWire>> =
                CircuitBuilder::streaming_garbling(GIn(n), CAP, GARBLE_SEED, tx, build_garble);
            (g.output_value, g.gate_count.nonfree_gate_count())
        });
        let e_handle = s.spawn(|| {
            let mut rng = ChaChaRng::seed_from_u64(GARBLE_SEED);
            let hasher = AesCcrGateHasher::from_rng(&mut rng);
            let e: StreamingResult<EvaluateMode<AesCcrGateHasher, _>, _, Vec<EvaluatedWire>> =
                CircuitBuilder::streaming_evaluation(
                    EIn {
                        labels,
                        bits: input_bits,
                    },
                    CAP,
                    t_label,
                    f_label,
                    hasher,
                    rx,
                    build_eval,
                );
            (e.output_value, e.gate_count.nonfree_gate_count())
        });
        let (g_out, g_ct) = g_handle.join().unwrap();
        let (e_out, e_ct) = e_handle.join().unwrap();
        assert_eq!(g_ct, e_ct, "garbler vs evaluator nonfree gate count");
        (g_out, e_out, g_ct)
    });

    assert_eq!(garbled_outs.len(), exec_res.output_value.len());
    assert_eq!(eval_outs.len(), exec_res.output_value.len());
    for ((g_w, e_w), &bit) in garbled_outs
        .iter()
        .zip(eval_outs.iter())
        .zip(exec_res.output_value.iter())
    {
        assert_eq!(
            e_w.active_label,
            g_w.select(bit),
            "garbled evaluated output label disagrees with ExecuteMode bit"
        );
        assert_ne!(e_w.active_label, g_w.select(!bit));
    }

    (exec_res.output_value, exec_gates, ct_count)
}

fn count_garble_only<F>(n: usize, build: F) -> u64
where
    F: Fn(&mut StreamingMode<GarbleMode<AesCcrGateHasher, Count>>, &Vec<WireId>) -> Vec<WireId>,
{
    let g: StreamingResult<GarbleMode<AesCcrGateHasher, Count>, _, Vec<GarbledWire>> =
        CircuitBuilder::streaming_garbling(GIn(n), CAP, GARBLE_SEED, Count(0), build);
    g.ciphertext_handler_result
}

#[test]
fn quintic_matches_p3() {
    let mut rng = ChaChaRng::seed_from_u64(0x5155_494e_5449_4301);
    let mut cases: Vec<([u32; 5], [u32; 5])> = vec![
        ([0; 5], [P - 1; 5]),
        ([P - 1; 5], [P - 1; 5]),
        ([1, 2, 3, 4, 5], [6, 7, 8, 9, 10]),
        ([0, 0, 0, 0, 1], [0, 0, 0, 0, 1]),
        ([1, 0, 0, 0, 0], [P - 1, 1, P - 2, 2, 3]),
        ([0, 0, 0, 1, 0], [0, 0, 1, 0, 0]),
    ];
    for _ in 0..24 {
        cases.push((
            std::array::from_fn(|_| rng.gen_range(0..P)),
            std::array::from_fn(|_| rng.gen_range(0..P)),
        ));
    }

    let mut school_exec = 0u64;
    let mut pair_exec = 0u64;

    for (idx, &(a, b)) in cases.iter().enumerate() {
        let inp = bits(&[a, b].concat());
        // Add / Sub / MulSchool / MulPair
        let na = native(a);
        let nb = native(b);

        let r_add: StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(Plain(inp.clone()), CAP, |c, w| {
                q::add(c, &Q::from_wires(&w[..155]), &Q::from_wires(&w[155..])).flatten()
            });
        assert_eq!(decode(&r_add.output_value), coeff(na + nb));

        let r_sub: StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(Plain(inp.clone()), CAP, |c, w| {
                q::sub(c, &Q::from_wires(&w[..155]), &Q::from_wires(&w[155..])).flatten()
            });
        assert_eq!(decode(&r_sub.output_value), coeff(na - nb));

        for school in [true, false] {
            let r: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(Plain(inp.clone()), CAP, |c, w| {
                    let qa = Q::from_wires(&w[..155]);
                    let qb = Q::from_wires(&w[155..]);
                    if school {
                        q::mul_school(c, &qa, &qb).flatten()
                    } else {
                        q::mul(c, &qa, &qb).flatten()
                    }
                });
            assert_eq!(decode(&r.output_value), coeff(na * nb));
            if idx == 0 {
                if school {
                    school_exec = r.gate_count.nonfree_gate_count();
                } else {
                    pair_exec = r.gate_count.nonfree_gate_count();
                }
            }
        }
    }

    // Verify garbler ciphertext parity & label evaluation for both 25-product and 15-product.
    let sample_in = bits(&[[1, 2, 3, 4, 5], [6, 7, 8, 9, 10]].concat());
    let (out_school, ex_s, ct_s) = exec_and_garble(
        sample_in.clone(),
        |c, w| q::mul_school(c, &Q::from_wires(&w[..155]), &Q::from_wires(&w[155..])).flatten(),
        |c, w| q::mul_school(c, &Q::from_wires(&w[..155]), &Q::from_wires(&w[155..])).flatten(),
        |c, w| q::mul_school(c, &Q::from_wires(&w[..155]), &Q::from_wires(&w[155..])).flatten(),
    );
    let ct_s_handler = count_garble_only(310, |c, w| {
        q::mul_school(c, &Q::from_wires(&w[..155]), &Q::from_wires(&w[155..])).flatten()
    });
    assert_eq!(decode(&out_school), coeff(native([1, 2, 3, 4, 5]) * native([6, 7, 8, 9, 10])));
    assert_eq!(ex_s, ct_s);
    assert_eq!(ex_s, ct_s_handler);
    assert_eq!(ex_s, school_exec);

    let (out_pair, ex_p, ct_p) = exec_and_garble(
        sample_in,
        |c, w| q::mul(c, &Q::from_wires(&w[..155]), &Q::from_wires(&w[155..])).flatten(),
        |c, w| q::mul(c, &Q::from_wires(&w[..155]), &Q::from_wires(&w[155..])).flatten(),
        |c, w| q::mul(c, &Q::from_wires(&w[..155]), &Q::from_wires(&w[155..])).flatten(),
    );
    let ct_p_handler = count_garble_only(310, |c, w| {
        q::mul(c, &Q::from_wires(&w[..155]), &Q::from_wires(&w[155..])).flatten()
    });
    assert_eq!(decode(&out_pair), coeff(native([1, 2, 3, 4, 5]) * native([6, 7, 8, 9, 10])));
    assert_eq!(ex_p, ct_p);
    assert_eq!(ex_p, ct_p_handler);
    assert_eq!(ex_p, pair_exec);

    eprintln!(
        "QUINTIC_MUL_COMPARE school_25_nonfree={ex_s} school_25_ct={ct_s_handler} pair_15_nonfree={ex_p} pair_15_ct={ct_p_handler} savings={:.2}%",
        100.0 * (ex_s - ex_p) as f64 / ex_s as f64
    );
    assert!(ex_p < ex_s, "15-product multiplier must use fewer non-free gates than 25-product");
}

#[test]
fn canonical_encoding_accepts_valid_and_rejects_adversarial() {
    for &(v, want) in &[
        (0u32, true),
        (1, true),
        (0x7eff_ffff, true),
        (P - 2, true),
        (P - 1, true),
        (P, false),
        (P + 1, false),
        (0x7f00_0002, false),
        (0x7fff_ffff, false),
    ] {
        let (out, ex, ct) = exec_and_garble(
            bits(&[v]),
            |c, w| vec![f::is_canonical(c, w)],
            |c, w| vec![f::is_canonical(c, w)],
            |c, w| vec![f::is_canonical(c, w)],
        );
        assert_eq!(out, vec![want], "base is_canonical({v:#x})");
        assert_eq!(ex, ct);
    }

    // Quintic canonical check: valid passes; making any coordinate >= P fails.
    let valid_q = [0, 1, 123456, P - 2, P - 1];
    let (out, ex, ct) = exec_and_garble(
        bits(&valid_q),
        |c, w| vec![q::canonical(c, &Q::from_wires(w))],
        |c, w| vec![q::canonical(c, &Q::from_wires(w))],
        |c, w| vec![q::canonical(c, &Q::from_wires(w))],
    );
    assert_eq!(out, vec![true]);
    assert_eq!(ex, ct);

    for coord in 0..5 {
        for bad_val in [P, P + 1, 0x7fff_ffff] {
            let mut bad = valid_q;
            bad[coord] = bad_val;
            let r: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(Plain(bits(&bad)), CAP, |c, w| {
                    vec![q::canonical(c, &Q::from_wires(w))]
                });
            assert_eq!(
                r.output_value,
                vec![false],
                "quintic canonical accepted coord={coord} val={bad_val:#x}"
            );
        }
    }
    eprintln!("CANONICAL_CHECK base_and_quintic=ok quintic_nonfree={ex}");
}

#[test]
fn poseidon_matches_p3() {
    let mut rng = ChaChaRng::seed_from_u64(0x504f_5345_4944_4f4e);
    for width in [16usize, 24] {
        let mut vectors: Vec<Vec<u32>> = vec![
            vec![0; width],
            vec![P - 1; width],
            (0..width as u32).collect(),
            (0..width as u32).map(|i| P - 1 - i).collect(),
        ];
        for _ in 0..6 {
            vectors.push((0..width).map(|_| rng.gen_range(0..P)).collect());
        }
        let mut exec_gates = 0u64;
        for xs in &vectors {
            let expected = if width == 16 {
                let a: [KB; 16] = std::array::from_fn(|i| KB::from_u32(xs[i]));
                default_koalabear_poseidon2_16()
                    .permute(a)
                    .iter()
                    .map(|x| x.as_canonical_u32())
                    .collect::<Vec<_>>()
            } else {
                let a: [KB; 24] = std::array::from_fn(|i| KB::from_u32(xs[i]));
                default_koalabear_poseidon2_24()
                    .permute(a)
                    .iter()
                    .map(|x| x.as_canonical_u32())
                    .collect::<Vec<_>>()
            };
            let r: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(Plain(bits(xs)), CAP, |c, w| {
                    let mut s: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
                    poseidon::permute(c, &mut s);
                    s.into_iter().flat_map(|x| x.0).collect::<Vec<_>>()
                });
            assert_eq!(decode(&r.output_value), expected);
            exec_gates = r.gate_count.nonfree_gate_count();
        }
        // Check GarbleMode + EvaluateMode parity on one random vector.
        let sample = &vectors[4];
        let (out, ex, ct) = exec_and_garble(
            bits(sample),
            |c, w| {
                let mut s: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
                poseidon::permute(c, &mut s);
                s.into_iter().flat_map(|x| x.0).collect()
            },
            |c, w| {
                let mut s: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
                poseidon::permute(c, &mut s);
                s.into_iter().flat_map(|x| x.0).collect()
            },
            |c, w| {
                let mut s: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
                poseidon::permute(c, &mut s);
                s.into_iter().flat_map(|x| x.0).collect()
            },
        );
        let ct_handler = count_garble_only(width * 31, |c, w| {
            let mut s: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
            poseidon::permute(c, &mut s);
            s.into_iter().flat_map(|x| x.0).collect()
        });
        assert_eq!(ex, exec_gates);
        assert_eq!(ex, ct);
        assert_eq!(ex, ct_handler);
        assert_eq!(decode(&out).len(), width);
        eprintln!("POSEIDON2 width={width} nonfree={ex} garble_ct={ct_handler}");
    }
}

#[test]
fn compact_rounds() {
    let mut rng = ChaChaRng::seed_from_u64(0x5355_4d43_4845_434b);
    for trial in 0..8 {
        let mut r_ef = || native(std::array::from_fn(|_| rng.gen_range(0..P)));
        let (a, b, d, e, x) = (r_ef(), r_ef(), r_ef(), r_ef(), r_ef());
        for degree in [2usize, 3] {
            let eval = |z: EF| a + b * z + d * z * z + if degree == 3 { e * z * z * z } else { EF::ZERO };
            let claim = eval(EF::ZERO) + eval(EF::ONE);
            let mut values = vec![claim, eval(EF::ZERO), eval(EF::from_u32(2))];
            if degree == 3 {
                values.push(eval(EF::from_u32(3)));
            }
            values.push(x);
            let raw: Vec<u32> = values.into_iter().flat_map(coeff).collect();
            let build = |c: &mut StreamingMode<ExecuteMode>, w: &Vec<WireId>| {
                let v: Vec<Q> = w.chunks_exact(155).map(Q::from_wires).collect();
                sumcheck::spartan(c, &v[0], &v[1..v.len() - 1], v.last().unwrap()).flatten()
            };
            let r: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(Plain(bits(&raw)), CAP, build);
            let want = coeff(eval(x));
            assert_eq!(decode(&r.output_value), want);

            // Adversarial mutation of each input field (claim, h0, h2, [h3], x) must change output.
            if trial == 0 {
                let ct_handler = count_garble_only(raw.len() * 31, |c, w| {
                    let v: Vec<Q> = w.chunks_exact(155).map(Q::from_wires).collect();
                    sumcheck::spartan(c, &v[0], &v[1..v.len() - 1], v.last().unwrap()).flatten()
                });
                assert_eq!(r.gate_count.nonfree_gate_count(), ct_handler);
                eprintln!(
                    "SPARTAN_SUMCHECK degree={degree} nonfree={} garble_ct={ct_handler}",
                    r.gate_count.nonfree_gate_count()
                );
                for slot in 0..(raw.len() / 5) {
                    let mut bad = raw.clone();
                    bad[slot * 5] = (bad[slot * 5] + 1) % P;
                    let rb: StreamingResult<ExecuteMode, _, Vec<bool>> =
                        CircuitBuilder::streaming_execute(Plain(bits(&bad)), CAP, build);
                    assert_ne!(
                        decode(&rb.output_value),
                        want,
                        "mutated Spartan sumcheck slot {slot} produced identical evaluation"
                    );
                }
            }
        }

        // WHIR quadratic compact round: p(z) = a + b*z + d*z^2 -> h(0)=a, h(inf)=d, claim=2a+b+d.
        let eval_w = |z: EF| a + b * z + d * z * z;
        let claim = eval_w(EF::ZERO) + eval_w(EF::ONE);
        let raw_w: Vec<u32> = [claim, a, d, x].into_iter().flat_map(coeff).collect();
        let build_w = |c: &mut StreamingMode<ExecuteMode>, w: &Vec<WireId>| {
            let v: Vec<Q> = w.chunks_exact(155).map(Q::from_wires).collect();
            sumcheck::whir(c, &v[0], &v[1], &v[2], &v[3]).flatten()
        };
        let rw: StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(Plain(bits(&raw_w)), CAP, build_w);
        let want_w = coeff(eval_w(x));
        assert_eq!(decode(&rw.output_value), want_w);
        if trial == 0 {
            let ct_w = count_garble_only(raw_w.len() * 31, |c, w| {
                let v: Vec<Q> = w.chunks_exact(155).map(Q::from_wires).collect();
                sumcheck::whir(c, &v[0], &v[1], &v[2], &v[3]).flatten()
            });
            assert_eq!(rw.gate_count.nonfree_gate_count(), ct_w);
            eprintln!(
                "WHIR_SUMCHECK degree=2 nonfree={} garble_ct={ct_w}",
                rw.gate_count.nonfree_gate_count()
            );
            for slot in 0..4 {
                let mut bad = raw_w.clone();
                bad[slot * 5] = (bad[slot * 5] + 1) % P;
                let rb: StreamingResult<ExecuteMode, _, Vec<bool>> =
                    CircuitBuilder::streaming_execute(Plain(bits(&bad)), CAP, build_w);
                assert_ne!(
                    decode(&rb.output_value),
                    want_w,
                    "mutated WHIR sumcheck slot {slot} produced identical evaluation"
                );
            }
        }
    }
}

#[test]
fn transcript_matches_pinned_p3() {
    // 1. Zero, partial (1, 7), exact full (8), and multi-block (9, 16, 17) absorbs + squeeze + finalize.
    for len in [0usize, 1, 7, 8, 9, 16, 17] {
        let xs: Vec<u32> = (0..len as u32).map(|i| ((i + 3) * 9876543) % P).collect();
        let mut native = DuplexChallenger::<KB, _, 16, 8>::new(default_koalabear_poseidon2_16());
        for &x in &xs {
            native.observe(KB::from_u32(x));
        }
        let mut expected = Vec::new();
        for _ in 0..10 {
            let s: KB = native.sample();
            expected.push(s.as_canonical_u32());
        }
        expected.extend(native.finalize().iter().map(|x| x.as_canonical_u32()));

        let r: StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(Plain(bits(&xs)), CAP, |c, w| {
                let v: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
                let mut tr = poseidon::Challenger::new();
                tr.observe_slice(c, &v);
                let mut out = Vec::new();
                for _ in 0..10 {
                    out.extend(tr.sample(c).0);
                }
                for x in tr.finalize(c) {
                    out.extend(x.0);
                }
                out
            });
        assert_eq!(decode(&r.output_value), expected, "duplex len={len}");
    }

    // 2. Length-binding anti-collision: [5, 7] vs [5, 7, 0, 0] must yield distinct challenges.
    let run_seq = |seq: &[u32]| {
        let r: StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(Plain(bits(seq)), CAP, |c, w| {
                let v: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
                let mut tr = poseidon::Challenger::new();
                tr.observe_slice(c, &v);
                let mut out = Vec::new();
                for _ in 0..8 {
                    out.extend(tr.sample(c).0);
                }
                out
            });
        decode(&r.output_value)
    };
    assert_ne!(run_seq(&[5, 7]), run_seq(&[5, 7, 0, 0]));

    // 3. Proof-of-work grinding check_witness (valid and mutated) + quintic observe/sample + garble parity.
    let prefix: Vec<u32> = (0..11).map(|i| ((i + 1) * 1234567) % P).collect();
    let mut native_pow = DuplexChallenger::<KB, _, 16, 8>::new(default_koalabear_poseidon2_16());
    for &x in &prefix {
        native_pow.observe(KB::from_u32(x));
    }
    let witness = native_pow.grind(8).as_canonical_u32();
    let ext_sample: EF = native_pow.sample();
    let want_ext = coeff(ext_sample);
    let mut native_bad = DuplexChallenger::<KB, _, 16, 8>::new(default_koalabear_poseidon2_16());
    for &x in &prefix {
        native_bad.observe(KB::from_u32(x));
    }
    let bad_witness = (witness + 1) % P;
    let bad_native_ok = native_bad.check_witness(8, KB::from_u32(bad_witness));
    assert!(!bad_native_ok, "choose distinct bad witness");

    let mut inp_good = prefix.clone();
    inp_good.push(witness);
    let (out_good, ex_g, ct_g) = exec_and_garble(
        bits(&inp_good),
        |c, w| {
            let v: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
            let mut tr = poseidon::Challenger::new();
            tr.observe_slice(c, &v[..11]);
            let ok = tr.check_witness(c, 8, &v[11]);
            let ext = tr.sample_ext(c);
            let mut out = vec![ok];
            out.extend(ext.flatten());
            out
        },
        |c, w| {
            let v: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
            let mut tr = poseidon::Challenger::new();
            tr.observe_slice(c, &v[..11]);
            let ok = tr.check_witness(c, 8, &v[11]);
            let ext = tr.sample_ext(c);
            let mut out = vec![ok];
            out.extend(ext.flatten());
            out
        },
        |c, w| {
            let v: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
            let mut tr = poseidon::Challenger::new();
            tr.observe_slice(c, &v[..11]);
            let ok = tr.check_witness(c, 8, &v[11]);
            let ext = tr.sample_ext(c);
            let mut out = vec![ok];
            out.extend(ext.flatten());
            out
        },
    );
    assert_eq!(ex_g, ct_g);
    assert!(out_good[0], "valid PoW witness rejected");
    assert_eq!(decode(&out_good[1..]), want_ext);

    let mut inp_bad = prefix;
    inp_bad.push(bad_witness);
    let rb: StreamingResult<ExecuteMode, _, Vec<bool>> =
        CircuitBuilder::streaming_execute(Plain(bits(&inp_bad)), CAP, |c, w| {
            let v: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
            let mut tr = poseidon::Challenger::new();
            tr.observe_slice(c, &v[..11]);
            vec![tr.check_witness(c, 8, &v[11])]
        });
    assert_eq!(rb.output_value, vec![false], "invalid PoW witness accepted");

    // 4. Exact uniform bit sampling threshold check against KoalaBear::SAMPLING_BITS_M.
    for k in 0..=30usize {
        assert_eq!(
            poseidon::sampling_bits_threshold(k) as u64,
            KB::SAMPLING_BITS_M[k],
            "SAMPLING_BITS_M mismatch at k={k}"
        );
    }
    // Check boundary P - 1 rejected and P - 2 accepted by lt_const(x, threshold).
    for k in [1usize, 7, 16, 24] {
        let m = poseidon::sampling_bits_threshold(k);
        assert_eq!(m, P - 1);
        for &(val, want_ok) in &[(0u32, true), (P - 2, true), (P - 1, false)] {
            let r: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(Plain(bits(&[val])), CAP, |c, w| {
                    vec![poseidon::lt_const(c, &Fe::from_wires(w), m)]
                });
            assert_eq!(r.output_value, vec![want_ok], "k={k} val={val}");
        }
    }

    eprintln!("TRANSCRIPT_POW_AND_UNIFORM nonfree={ex_g} garble_ct={ct_g}");
}

#[test]
fn leaf_and_node_match_pinned_p3() {
    let hash = PaddingFreeSponge::<_, 24, 16, 8>::new(default_koalabear_poseidon2_24());
    let comp = TruncatedPermutation::<_, 2, 8, 16>::new(default_koalabear_poseidon2_16());

    // Leaf hashing across empty, partial, exact full, and multi-block lengths.
    for len in [0usize, 1, 8, 15, 16, 17, 19, 32, 33] {
        let xs: Vec<u32> = (0..len as u32).map(|i| (i * 1009 + 7) % P).collect();
        let want: [KB; 8] = hash.hash_iter(xs.iter().copied().map(KB::from_u32));
        let r: StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(Plain(bits(&xs)), CAP, |c, w| {
                let v: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
                poseidon::leaf(c, &v)
                    .into_iter()
                    .flat_map(|x| x.0)
                    .collect()
            });
        assert_eq!(
            decode(&r.output_value),
            want.iter().map(|x| x.as_canonical_u32()).collect::<Vec<_>>(),
            "leaf hash len={len}"
        );
    }

    // Build a depth-4 (16-leaf) Merkle tree natively and verify paths + adversarial mutations in circuit & garbled.
    let mut rng = ChaChaRng::seed_from_u64(0x4d45_524b_4c45_0004);
    let leaf_rows: Vec<[u32; 4]> = (0..16)
        .map(|_| std::array::from_fn(|_| rng.gen_range(0..P)))
        .collect();
    let mut levels: Vec<Vec<[KB; 8]>> = vec![
        leaf_rows
            .iter()
            .map(|row| hash.hash_iter(row.iter().copied().map(KB::from_u32)))
            .collect(),
    ];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let next: Vec<[KB; 8]> = prev
            .chunks_exact(2)
            .map(|pair| comp.compress([pair[0], pair[1]]))
            .collect();
        levels.push(next);
    }
    let root: [u32; 8] = std::array::from_fn(|i| levels.last().unwrap()[0][i].as_canonical_u32());

    for idx in [0usize, 5, 10, 15] {
        let mut siblings = Vec::new();
        let mut pos = idx;
        for lvl in 0..4 {
            let sib = levels[lvl][pos ^ 1];
            siblings.extend(sib.iter().map(|x| x.as_canonical_u32()));
            pos >>= 1;
        }
        // Input layout: 4 leaf elements, 32 sibling elements (4*8), 8 expected root elements, 4 index bits.
        let mut words = Vec::new();
        words.extend_from_slice(&leaf_rows[idx]);
        words.extend_from_slice(&siblings);
        words.extend_from_slice(&root);
        let mut inp = bits(&words);
        for b in 0..4 {
            inp.push(((idx >> b) & 1) == 1);
        }

        let build = |c: &mut StreamingMode<ExecuteMode>, w: &Vec<WireId>| {
            let fe_count = 4 + 32 + 8;
            let fes: Vec<Fe> = w[..fe_count * 31]
                .chunks_exact(31)
                .map(Fe::from_wires)
                .collect();
            let idx_bits = &w[fe_count * 31..];
            let leaf_d = poseidon::leaf(c, &fes[..4]);
            let sibs: Vec<[Fe; 8]> = (0..4)
                .map(|l| std::array::from_fn(|j| fes[4 + l * 8 + j].clone()))
                .collect();
            let exp_root: [Fe; 8] = std::array::from_fn(|j| fes[36 + j].clone());
            let got = poseidon::merkle_path_root(c, &leaf_d, idx_bits, &sibs);
            vec![poseidon::digest_eq(c, &got, &exp_root)]
        };

        let r: StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(Plain(inp.clone()), CAP, build);
        assert_eq!(r.output_value, vec![true], "merkle path idx={idx}");

        if idx == 5 {
            // Garble + evaluate parity.
            let (out, ex, ct) = exec_and_garble(
                inp.clone(),
                build,
                |c, w| {
                    let fe_count = 4 + 32 + 8;
                    let fes: Vec<Fe> = w[..fe_count * 31]
                        .chunks_exact(31)
                        .map(Fe::from_wires)
                        .collect();
                    let idx_bits = &w[fe_count * 31..];
                    let leaf_d = poseidon::leaf(c, &fes[..4]);
                    let sibs: Vec<[Fe; 8]> = (0..4)
                        .map(|l| std::array::from_fn(|j| fes[4 + l * 8 + j].clone()))
                        .collect();
                    let exp_root: [Fe; 8] = std::array::from_fn(|j| fes[36 + j].clone());
                    let got = poseidon::merkle_path_root(c, &leaf_d, idx_bits, &sibs);
                    vec![poseidon::digest_eq(c, &got, &exp_root)]
                },
                |c, w| {
                    let fe_count = 4 + 32 + 8;
                    let fes: Vec<Fe> = w[..fe_count * 31]
                        .chunks_exact(31)
                        .map(Fe::from_wires)
                        .collect();
                    let idx_bits = &w[fe_count * 31..];
                    let leaf_d = poseidon::leaf(c, &fes[..4]);
                    let sibs: Vec<[Fe; 8]> = (0..4)
                        .map(|l| std::array::from_fn(|j| fes[4 + l * 8 + j].clone()))
                        .collect();
                    let exp_root: [Fe; 8] = std::array::from_fn(|j| fes[36 + j].clone());
                    let got = poseidon::merkle_path_root(c, &leaf_d, idx_bits, &sibs);
                    vec![poseidon::digest_eq(c, &got, &exp_root)]
                },
            );
            assert_eq!(out, vec![true]);
            assert_eq!(ex, ct);
            eprintln!("MERKLE_DEPTH4_PATH nonfree={ex} garble_ct={ct}");

            // Adversarial mutations: flip leaf bit, flip sibling bit, flip root bit, flip index bit.
            for (label, bit_pos) in [
                ("leaf", 0usize),
                ("sibling", 4 * 31 + 10),
                ("root", 36 * 31 + 3),
                ("index", (4 + 32 + 8) * 31 + 1),
            ] {
                let mut bad = inp.clone();
                bad[bit_pos] = !bad[bit_pos];
                let rb: StreamingResult<ExecuteMode, _, Vec<bool>> =
                    CircuitBuilder::streaming_execute(Plain(bad), CAP, build);
                assert_eq!(
                    rb.output_value,
                    vec![false],
                    "adversarial merkle mutation ({label}) was accepted"
                );
            }
        }
    }
}

#[derive(Deserialize, Clone)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum TraceEvent {
    Observe {
        values: Vec<u32>,
    },
    ObserveCommitment {
        roots: usize,
        values: Vec<u32>,
    },
    Sample {
        values: Vec<u32>,
    },
    SampleUniformBits {
        bits: usize,
        resample: bool,
        value: Option<usize>,
    },
}

fn build_trace_replay_circuit<C: CircuitContext>(
    c: &mut C,
    w: &[W],
    events: &[TraceEvent],
) -> Vec<W> {
    let observed: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
    let mut cursor = 0usize;
    let mut tr = poseidon::Challenger::new();
    let mut checks = Vec::new();
    for ev in events {
        match ev {
            TraceEvent::Observe { values } => {
                for _ in values {
                    checks.push(f::is_canonical(c, &observed[cursor].0));
                    tr.observe(c, &observed[cursor]);
                    cursor += 1;
                }
            }
            TraceEvent::ObserveCommitment { roots, values } => {
                assert_eq!(*roots, 1, "control profile expects single-root commitment");
                for _ in values {
                    checks.push(f::is_canonical(c, &observed[cursor].0));
                    tr.observe(c, &observed[cursor]);
                    cursor += 1;
                }
            }
            TraceEvent::Sample { values } => {
                for &want in values {
                    let got = tr.sample(c);
                    checks.push(f::eq(c, &got, &Fe::constant(want)));
                }
            }
            TraceEvent::SampleUniformBits {
                bits: nb,
                resample,
                value,
            } => {
                assert!(*resample);
                let want = value.expect("archived trace sample_uniform_bits has value");
                let (got_bits, accepted) = tr.sample_uniform_bits_fail_closed(c, *nb);
                checks.push(accepted);
                for (i, &bit_wire) in got_bits.iter().enumerate() {
                    let want_bit = ((want >> i) & 1) == 1;
                    let eq_bit = if want_bit {
                        bit_wire
                    } else {
                        m12_gates::not(c, bit_wire)
                    };
                    checks.push(eq_bit);
                }
            }
        }
    }
    assert_eq!(cursor, observed.len());
    vec![f::and_all(c, &checks)]
}

#[test]
fn reproduce_all_215_archived_transcript_events() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/archived_control_transcript_trace.json"
    );
    let raw_bytes = std::fs::read(path).expect("archived trace fixture");
    let sha: String = Sha256::digest(&raw_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        sha, "acfddd1502c74ad951e6b3eb7969f2420ec7685fcf54875f657988263a38b343",
        "archived control transcript trace SHA-256 mismatch"
    );

    let events: Vec<TraceEvent> = serde_json::from_slice(&raw_bytes).expect("parse trace json");
    assert_eq!(events.len(), 215);

    // 1. Native P3 DuplexChallenger replay of all 215 events.
    let mut native = DuplexChallenger::<KB, _, 16, 8>::new(default_koalabear_poseidon2_16());
    let mut observed_inputs = Vec::new();
    for (idx, ev) in events.iter().enumerate() {
        match ev {
            TraceEvent::Observe { values } | TraceEvent::ObserveCommitment { values, .. } => {
                for &v in values {
                    native.observe(KB::from_u32(v));
                    observed_inputs.push(v);
                }
            }
            TraceEvent::Sample { values } => {
                for &want in values {
                    let got: KB = native.sample();
                    assert_eq!(got.as_canonical_u32(), want, "native mismatch at event {idx}");
                }
            }
            TraceEvent::SampleUniformBits {
                bits: nb,
                resample,
                value,
            } => {
                assert!(*resample);
                let got = native.sample_uniform_bits::<true>(*nb).unwrap();
                assert_eq!(got, value.unwrap(), "native uniform bits mismatch at event {idx}");
            }
        }
    }

    // 2. Circuit ExecuteMode + GarbleMode + EvaluateMode replay of all 215 events.
    let input_bits = bits(&observed_inputs);
    let t0 = std::time::Instant::now();
    let (out, ex_gates, ct_count) = exec_and_garble(
        input_bits.clone(),
        |c, w| build_trace_replay_circuit(c, w, &events),
        |c, w| build_trace_replay_circuit(c, w, &events),
        |c, w| build_trace_replay_circuit(c, w, &events),
    );
    let elapsed = t0.elapsed().as_secs_f64();
    assert_eq!(out, vec![true], "circuit replay of 215 archived events failed");
    assert_eq!(ex_gates, ct_count, "215-event trace execute vs garble count");

    // 3. Adversarial mutation: flip 1 bit in an observed input -> circuit & garbled must reject.
    let mut bad_bits = input_bits;
    bad_bits[0] = !bad_bits[0];
    let (bad_out, _, _) = exec_and_garble(
        bad_bits,
        |c, w| build_trace_replay_circuit(c, w, &events),
        |c, w| build_trace_replay_circuit(c, w, &events),
        |c, w| build_trace_replay_circuit(c, w, &events),
    );
    assert_eq!(bad_out, vec![false], "mutated archived trace was accepted");

    eprintln!(
        "ARCHIVED_215_TRACE_REPLAY events=215 observed_fe={} nonfree={ex_gates} garble_ct={ct_count} elapsed_s={elapsed:.2}",
        observed_inputs.len()
    );
}
