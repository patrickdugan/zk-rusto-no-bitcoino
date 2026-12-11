#!/usr/bin/env python3
"""Generate pqgc02_s1_garble.rs: Security-track S1-PQ256 Privacy-Free Half-Gates
(256-bit wire labels, SHA-256-CCR gate hasher, 32 B/AND, measured explicit
input-label commitment & delivery across all 1,361,728 input bits + all 10 controls).

Reuses the exact config loader, Shape verifier, physical_audit, and parser controls
from pqgc02_garble.rs, replacing the 128-bit AES-CCR GSV trial runner with a real
streaming 256-bit SHA-256-CCR Privacy-Free Half-Gates engine (zero new Cargo deps).
"""
from pathlib import Path

SRC = Path("./work/round0-v48-repro/trace05b/integrations/bitvm3-nova/whir-bitvm/src/bin/pqgc02_garble.rs")
DST = Path("./work/round0-v48-repro/trace05b/integrations/bitvm3-nova/whir-bitvm/src/bin/pqgc02_s1_garble.rs")

src = SRC.read_text()

# Split right before `fn run_trial(` and replace from `fn run_trial(` to end of file!
marker = "\nfn run_trial(\n"
idx = src.index(marker)
prefix = src[:idx]

s1_tail = r'''
// ============================================================================
// S1-PQ256 Security-Track Backend: 256-bit Privacy-Free Half-Gates SHA-256-CCR
// - 32-byte wire labels (L0, L1 = L0 ^ Delta, Delta[0] |= 1)
// - 32 bytes/AND emitted ciphertext (single half-gate T_G = H(L0) ^ H(L0^Delta) ^ R0)
// - Domain-separated keyed SHA-256-CCR (full 256-bit session salt absorbed as
//   64-byte prefix block, then single-block SHA-256 per gate call: [label_32 || gid_8])
// - Explicit measured input-label commitment & delivery (64 B commit + 32 B label per bit)
// - All 10 tournament controls verified; security_flags remain false pending review.
// ============================================================================

#[inline(always)]
fn xor32(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

#[inline(always)]
fn hash_gate256(base: &Sha256, gid: u64, label: &[u8; 32]) -> [u8; 32] {
    let mut h = base.clone();
    let mut buf = [0u8; 40];
    buf[..32].copy_from_slice(label);
    buf[32..40].copy_from_slice(&gid.to_le_bytes());
    h.update(&buf);
    h.finalize().into()
}

fn commit_label256(tag: &[u8; 4], idx: u32, label: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag);
    h.update(idx.to_le_bytes());
    h.update(label);
    h.finalize().into()
}

fn make_base_hasher(salt: &[u8; 32]) -> Sha256 {
    let mut blk = [0u8; 64];
    blk[..32].copy_from_slice(salt);
    blk[32..60].copy_from_slice(b"PQGC02-S1-PFHG-SHA256-CCR-V1");
    Sha256::new_with_prefix(&blk)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EvalWire256 {
    label: [u8; 32],
    val: bool,
}

trait Engine256 {
    type Wire: Copy + std::fmt::Debug;
    fn constant(&self, bit: bool) -> Self::Wire;
    fn gate(&mut self, a: Self::Wire, b: Self::Wire, and: bool) -> Self::Wire;
    fn inline_mem(&mut self, input: &[Self::Wire], net: &MemNet) -> Vec<Self::Wire> {
        let mut w = Vec::with_capacity(2 + net.inputs + net.rows.len());
        w.push(self.constant(false));
        w.push(self.constant(true));
        w.extend_from_slice(input);
        for r in &net.rows {
            let c = self.gate(w[r.a as usize], w[r.b as usize], r.and);
            w.push(c);
        }
        net.outputs.iter().map(|&i| w[i]).collect()
    }
    fn inline_streamed(&mut self, input: &[Self::Wire], net: &StreamedNet) -> Vec<Self::Wire> {
        let mut w = Vec::with_capacity(2 + net.inputs + net.gates);
        w.push(self.constant(false));
        w.push(self.constant(true));
        w.extend_from_slice(input);
        let mut f = File::open(&net.path).unwrap();
        f.seek(SeekFrom::Start(net.data_offset)).unwrap();
        let mut buf = vec![0u8; 12 * CHUNK_GATES];
        let mut rem = net.gates;
        while rem > 0 {
            let n = rem.min(CHUNK_GATES);
            f.read_exact(&mut buf[..12 * n]).unwrap();
            for chunk in buf[..12 * n].chunks_exact(12) {
                let a = u32::from_le_bytes(chunk[0..4].try_into().unwrap()) as usize;
                let b = u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as usize;
                let t = u32::from_le_bytes(chunk[8..12].try_into().unwrap()) != 0;
                let c = self.gate(w[a], w[b], t);
                w.push(c);
            }
            rem -= n;
        }
        net.outputs.iter().map(|&i| w[i]).collect()
    }
    fn bits_eq(&mut self, a: &[Self::Wire], b: &[Self::Wire]) -> Self::Wire {
        let c1 = self.constant(true);
        let mut eq: Vec<_> = a
            .iter()
            .zip(b)
            .map(|(&x, &y)| {
                let d = self.gate(x, y, false);
                self.gate(d, c1, false)
            })
            .collect();
        while eq.len() > 1 {
            eq = eq.chunks_exact(2).map(|x| self.gate(x[0], x[1], true)).collect();
        }
        eq[0]
    }
    fn bits_eq_const(&mut self, a: &[Self::Wire], expected: &[u8]) -> Self::Wire {
        let c1 = self.constant(true);
        let mut eq: Vec<_> = a
            .iter()
            .enumerate()
            .map(|(i, &x)| {
                let want = (expected[i / 8] >> (i % 8)) & 1 == 1;
                if want { x } else { self.gate(x, c1, false) }
            })
            .collect();
        while eq.len() > 1 {
            eq = eq.chunks_exact(2).map(|x| self.gate(x[0], x[1], true)).collect();
        }
        eq[0]
    }
    fn run_matrix(&mut self, packet: &[Self::Wire], p: &MatrixProgram, mul: &MemNet) -> (Vec<Self::Wire>, Vec<Self::Wire>) {
        let mut words: Vec<[Self::Wire; 128]> = packet.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
        words.reserve(p.ops.len());
        for &[op, a, b] in &p.ops {
            let word = match op {
                0 => std::array::from_fn(|i| self.gate(words[a][i], words[b][i], false)),
                1 => {
                    let inp: Vec<_> = words[a].iter().chain(words[b].iter()).copied().collect();
                    self.inline_mem(&inp, mul).try_into().unwrap()
                }
                2 => {
                    let m = &p.linear_maps[a];
                    let net = MemNet {
                        inputs: 128,
                        outputs: m.outputs.clone(),
                        rows: m.rows.iter().map(|&[x, y]| Row { a: x as u32, b: y as u32, and: false }).collect(),
                        ands: 0,
                    };
                    self.inline_mem(&words[b], &net).try_into().unwrap()
                }
                3 => {
                    let c = decode(&p.constants[a], 16).unwrap();
                    std::array::from_fn(|i| self.constant((c[i / 8] >> (i % 8)) & 1 == 1))
                }
                _ => unreachable!(),
            };
            words.push(word);
        }
        let rhs = words[p.rhs_word];
        let eq = self.bits_eq(&rhs, &words[p.target_word]);
        let mut out = vec![eq];
        out.extend(rhs);
        let mut diag = Vec::with_capacity(p.diagnostic_words.len() * 128);
        for &id in &p.diagnostic_words {
            diag.extend_from_slice(&words[id]);
        }
        (out, diag)
    }
    fn run_stage(&mut self, input_bits: &[Self::Wire], p: &StageWordProgram, mul: &MemNet) -> (Vec<Self::Wire>, Vec<[Self::Wire; 128]>) {
        let mut words: Vec<[Self::Wire; 128]> = input_bits.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
        words.reserve(p.ops.len());
        for &[op, a, b] in &p.ops {
            let word = match op {
                0 => std::array::from_fn(|i| self.gate(words[a][i], words[b][i], false)),
                1 => {
                    let inp: Vec<_> = words[a].iter().chain(words[b].iter()).copied().collect();
                    self.inline_mem(&inp, mul).try_into().unwrap()
                }
                2 => {
                    let m = &p.linear_maps[a];
                    let net = MemNet {
                        inputs: 128,
                        outputs: m.outputs.clone(),
                        rows: m.rows.iter().map(|&[x, y]| Row { a: x as u32, b: y as u32, and: false }).collect(),
                        ands: 0,
                    };
                    self.inline_mem(&words[b], &net).try_into().unwrap()
                }
                3 => {
                    let c = decode(&p.constants[a], 16).unwrap();
                    std::array::from_fn(|i| self.constant((c[i / 8] >> (i % 8)) & 1 == 1))
                }
                4 => {
                    let blk = &p.transpose_blocks[a];
                    std::array::from_fn(|i_skip| words[blk[i_skip]][b])
                }
                _ => unreachable!(),
            };
            words.push(word);
        }
        let eqs = p.equalities.iter().map(|&[a, b]| self.bits_eq(&words[a], &words[b])).collect();
        let exports = p.export_words.iter().map(|&id| words[id]).collect();
        (eqs, exports)
    }
}

fn exec_circuit256<E: Engine256>(eng: &mut E, loaded: &Loaded, inputs: &[E::Wire]) -> Vec<E::Wire> {
    let mut out = eng.inline_streamed(&inputs[..PREFIX_INPUTS], &loaded.prefix);
    let (m, m_diag) = eng.run_matrix(&out[MATRIX_START..MATRIX_START + 93 * 128], &loaded.matrix, &loaded.mul);
    let v44_comb = eng.gate(out[0], m[0], true);
    out.push(m[0]);
    out.push(v44_comb);
    out.extend_from_slice(&m[1..]);

    let rs_in = gather_rs_inputs(&inputs[..PREFIX_INPUTS], &out, &m_diag);
    let (rs_eqs, rs_exp) = eng.run_stage(&rs_in, &loaded.ring_switch, &loaded.mul);
    let rs_accept = eng.gate(rs_eqs[0], rs_eqs[1], true);
    let s1_comb = eng.gate(out[65_994], rs_accept, true);
    out.push(rs_eqs[0]);
    out.push(rs_eqs[1]);
    out.push(rs_accept);
    out.push(s1_comb);
    for w in &rs_exp {
        out.extend_from_slice(w);
    }
    if loaded.mode == "ring-switch" {
        return out;
    }

    let (ma_prog, _) = loaded.merged_assist.as_ref().unwrap();
    let ma_in = gather_ma_inputs(&inputs[..PREFIX_INPUTS], &out);
    let (ma_eqs, ma_exp) = eng.run_stage(&ma_in, ma_prog, &loaded.mul);
    let assist_accept = eng.gate(ma_eqs[0], ma_eqs[1], true);
    let s2_a = eng.gate(out[66_126], assist_accept, true);
    let s2_comb = eng.gate(s2_a, ma_eqs[2], true);
    out.push(ma_eqs[0]);
    out.push(ma_eqs[1]);
    out.push(assist_accept);
    out.push(ma_eqs[2]);
    out.push(s2_comb);
    for w in &ma_exp {
        out.extend_from_slice(w);
    }
    if loaded.mode == "merged-assist" {
        return out;
    }

    let (full, _) = loaded.full.as_ref().unwrap();
    let plan = &full.plan;
    let c0 = eng.constant(false);
    let mut v38_ns = vec![c0; plan.v38_namespace_bits];
    for sp in &plan.v38_spans {
        let src_slice = if sp.src == "ext" {
            &inputs[sp.src_start..sp.src_start + sp.len]
        } else {
            &out[sp.src_start..sp.src_start + sp.len]
        };
        v38_ns[sp.dst_start..sp.dst_start + sp.len].copy_from_slice(src_slice);
    }
    let mut enforced_outs = Vec::with_capacity(3);
    for l in 0..3 {
        let inp: Vec<_> = plan.enforced_inputs[l].iter().map(|&i| v38_ns[i]).collect();
        enforced_outs.push(eng.inline_streamed(&inp, &full.enforced[l]));
    }
    let run_in: Vec<_> = plan
        .running_inputs
        .iter()
        .map(|&[k, idx]| if k == 0 { v38_ns[idx] } else { enforced_outs[idx / 256][idx % 256] })
        .collect();
    let running_out = eng.inline_streamed(&run_in, &full.running);
    let lane_in: Vec<_> = plan.lane_inputs.iter().map(|&i| v38_ns[i]).collect();
    let lane_out = eng.inline_streamed(&lane_in, &full.lane);
    const A_LVL: [usize; 3] = [7, 6, 6];
    let mut res_outs = Vec::with_capacity(3);
    for l in 0..3 {
        let inp: Vec<_> = if enforced_outs[l].len() > 256 {
            let mut v = Vec::with_capacity(full.residual[l].inputs);
            v.extend_from_slice(&enforced_outs[l][256..]);
            v.extend(plan.residual_inputs[l][128 * A_LVL[l]..].iter().map(|&i| v38_ns[i]));
            v
        } else {
            plan.residual_inputs[l].iter().map(|&i| v38_ns[i]).collect()
        };
        res_outs.push(eng.inline_streamed(&inp, &full.residual[l]));
    }
    let dir_in: Vec<_> = plan
        .direct_inputs
        .iter()
        .map(|&[k, idx]| match k {
            0 => v38_ns[idx],
            1 => lane_out[idx],
            2 => res_outs[0][idx],
            3 => res_outs[1][idx],
            4 => res_outs[2][idx],
            5 => running_out[idx],
            _ => unreachable!(),
        })
        .collect();
    let direct_out = eng.inline_streamed(&dir_in, &full.direct);
    let mut merkle_acc = Vec::with_capacity(3);
    for (l, lvl) in plan.merkle_levels.iter().enumerate() {
        let mut top_in = Vec::with_capacity(full.merkle_top[l].inputs);
        top_in.extend_from_slice(&v38_ns[lvl.cap_start..lvl.cap_start + lvl.k_cap * 256]);
        for slot in &lvl.slots {
            let mut pfx_in = Vec::with_capacity(full.merkle_prefix[l].inputs);
            pfx_in.extend_from_slice(&v38_ns[slot.row_start..slot.row_start + lvl.leaf_bytes * 8]);
            pfx_in.extend_from_slice(&v38_ns[slot.query_start..slot.query_start + lvl.p]);
            pfx_in.extend_from_slice(&v38_ns[slot.path_start..slot.path_start + lvl.p * 256]);
            top_in.extend(eng.inline_streamed(&pfx_in, &full.merkle_prefix[l]));
        }
        for slot in &lvl.slots {
            top_in.extend_from_slice(&v38_ns[slot.query_start + lvl.p..slot.query_start + lvl.p + slot.cap_bits]);
        }
        merkle_acc.push(eng.inline_streamed(&top_in, &full.merkle_top[l])[0]);
    }
    let m01 = eng.gate(merkle_acc[0], merkle_acc[1], true);
    let merkle_accept = eng.gate(m01, merkle_acc[2], true);
    let policy_ok = eng.bits_eq_const(&inputs[plan.policy_header_bit..plan.policy_header_bit + 512], &full.policy_expected);
    let init_cap_ok = eng.bits_eq(
        &inputs[plan.proof_initial_cap_bit..plan.proof_initial_cap_bit + 16_384],
        &inputs[plan.cap0_ext_bit..plan.cap0_ext_bit + 16_384],
    );
    let pub_bind = eng.gate(policy_ok, init_cap_ok, true);
    let parser_ok = eng.bits_eq_const(&inputs[plan.shape_header_bit..plan.shape_header_bit + 256], &full.shape_expected);
    let c1 = eng.gate(out[132_179], direct_out[0], true);
    let c2 = eng.gate(c1, merkle_accept, true);
    let c3 = eng.gate(c2, pub_bind, true);
    let final_accept = eng.gate(c3, parser_ok, true);

    out.push(direct_out[0]);
    out.push(merkle_acc[0]);
    out.push(merkle_acc[1]);
    out.push(merkle_acc[2]);
    out.push(merkle_accept);
    out.push(pub_bind);
    out.push(parser_ok);
    out.push(final_accept);
    out.extend_from_slice(&direct_out[1..257]);
    out
}

struct Garbler256 {
    base: Sha256,
    delta: [u8; 32],
    c0: [u8; 32],
    c1_zero: [u8; 32],
    gates: u64,
    ands: u64,
    writer: BufWriter<File>,
    ct_hasher: Sha256,
}

impl Engine256 for Garbler256 {
    type Wire = [u8; 32];
    #[inline(always)]
    fn constant(&self, bit: bool) -> [u8; 32] {
        if bit { self.c1_zero } else { self.c0 }
    }
    #[inline(always)]
    fn gate(&mut self, a: [u8; 32], b: [u8; 32], and: bool) -> [u8; 32] {
        self.gates += 1;
        if !and {
            xor32(a, b)
        } else {
            let gid = self.ands;
            self.ands += 1;
            let h0 = hash_gate256(&self.base, gid, &a);
            let a1 = xor32(a, self.delta);
            let h1 = hash_gate256(&self.base, gid, &a1);
            let tg = xor32(xor32(h0, h1), b);
            self.writer.write_all(&tg).unwrap();
            self.ct_hasher.update(&tg);
            h0
        }
    }
}

struct Evaluator256 {
    base: Sha256,
    c0: [u8; 32],
    c1_active: [u8; 32],
    gates: u64,
    ands: u64,
    reader: BufReader<File>,
    ct_hasher: Sha256,
    trace_xor_acc: [u8; 32],
    trace_mode: bool,
}

impl Engine256 for Evaluator256 {
    type Wire = EvalWire256;
    #[inline(always)]
    fn constant(&self, bit: bool) -> EvalWire256 {
        if bit {
            EvalWire256 { label: self.c1_active, val: true }
        } else {
            EvalWire256 { label: self.c0, val: false }
        }
    }
    #[inline(always)]
    fn gate(&mut self, a: EvalWire256, b: EvalWire256, and: bool) -> EvalWire256 {
        self.gates += 1;
        let out = if !and {
            EvalWire256 { label: xor32(a.label, b.label), val: a.val ^ b.val }
        } else {
            let gid = self.ands;
            self.ands += 1;
            let mut tg = [0u8; 32];
            self.reader.read_exact(&mut tg).unwrap();
            self.ct_hasher.update(&tg);
            let ha = hash_gate256(&self.base, gid, &a.label);
            if !a.val {
                EvalWire256 { label: ha, val: false }
            } else {
                EvalWire256 { label: xor32(xor32(ha, tg), b.label), val: b.val }
            }
        };
        if self.trace_mode {
            self.trace_xor_acc = xor32(self.trace_xor_acc, out.label);
        }
        out
    }
}

struct GarbleOut256 {
    salt: [u8; 32],
    delta: [u8; 32],
    c0: [u8; 32],
    c1_active: [u8; 32],
    in_zero: Vec<[u8; 32]>,
    out_zero: Vec<[u8; 32]>,
    ct_sha256: [u8; 32],
    gates: u64,
    ands: u64,
}

fn garble256_once(loaded: &Loaded, s: &Shape, path: &Path, seed: [u8; 32]) -> (GarbleOut256, u64) {
    let start = Instant::now();
    use rand::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed);
    let mut salt = [0u8; 32];
    let mut delta = [0u8; 32];
    let mut c0 = [0u8; 32];
    let mut c1_active = [0u8; 32];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut delta);
    delta[0] |= 1;
    rng.fill_bytes(&mut c0);
    rng.fill_bytes(&mut c1_active);
    let c1_zero = xor32(c1_active, delta);
    let mut in_zero = vec![[0u8; 32]; s.inputs];
    for w in &mut in_zero {
        rng.fill_bytes(w);
    }
    let file = File::create(path).unwrap();
    let mut g = Garbler256 {
        base: make_base_hasher(&salt),
        delta,
        c0,
        c1_zero,
        gates: 0,
        ands: 0,
        writer: BufWriter::with_capacity(8 * 1024 * 1024, file),
        ct_hasher: Sha256::new(),
    };
    let out_zero = exec_circuit256(&mut g, loaded, &in_zero);
    g.writer.flush().unwrap();
    let ct_sha256: [u8; 32] = g.ct_hasher.finalize().into();
    let garble_ns = start.elapsed().as_nanos() as u64;
    assert_eq!(g.gates, s.gates);
    assert_eq!(g.ands, s.ands);
    assert_eq!(out_zero.len(), s.outputs.len());
    (
        GarbleOut256 {
            salt,
            delta,
            c0,
            c1_active,
            in_zero,
            out_zero,
            ct_sha256,
            gates: g.gates,
            ands: g.ands,
        },
        garble_ns,
    )
}

fn eval256_once(
    loaded: &Loaded,
    s: &Shape,
    path: &Path,
    salt: &[u8; 32],
    c0: [u8; 32],
    c1_active: [u8; 32],
    active: &[EvalWire256],
    trace_mode: bool,
) -> (Vec<EvalWire256>, [u8; 32], u64, u64, u64) {
    let start = Instant::now();
    let file = File::open(path).unwrap();
    let mut e = Evaluator256 {
        base: make_base_hasher(salt),
        c0,
        c1_active,
        gates: 0,
        ands: 0,
        reader: BufReader::with_capacity(8 * 1024 * 1024, file),
        ct_hasher: Sha256::new(),
        trace_xor_acc: [0u8; 32],
        trace_mode,
    };
    let out = exec_circuit256(&mut e, loaded, active);
    let mut trailing = [0u8; 1];
    assert_eq!(e.reader.read(&mut trailing).unwrap(), 0, "exact ciphertext EOF");
    let ct_sha256: [u8; 32] = e.ct_hasher.finalize().into();
    let elapsed_ns = start.elapsed().as_nanos() as u64;
    assert_eq!(e.gates, s.gates);
    assert_eq!(e.ands, s.ands);
    (out, ct_sha256, e.gates, e.ands, elapsed_ns)
}

fn verify_ct_file256(path: &Path, expected_len: u64, expected_sha: &[u8; 32]) -> bool {
    let Ok(meta) = fs::metadata(path) else { return false };
    if meta.len() != expected_len {
        return false;
    }
    let Ok(mut f) = File::open(path) else { return false };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let Ok(n) = f.read(&mut buf) else { return false };
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let got: [u8; 32] = h.finalize().into();
    got == *expected_sha
}

fn run_trial(
    loaded: &Loaded,
    s: &Shape,
    dir: &Path,
    f: &Fixture,
    accept_bit: usize,
    previous: &mut Option<[u8; 32]>,
    do_replay_controls: bool,
) -> Value {
    let path = dir.join(format!("s1-temporary-{}.ct", f.trial));
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    println!("PQGC_S1_PHASE mode={} trial={} id={} garble256", loaded.mode, f.trial, f.id);
    let (g, garble_ns) = garble256_once(loaded, s, &path, seed);
    let expected_ct_bytes = s.ands * 32;
    assert!(verify_ct_file256(&path, expected_ct_bytes, &g.ct_sha256));

    // Measured explicit input-label commitment & delivery (64 B commit + 32 B active label per input bit)
    let acq_start = Instant::now();
    let mut in_commits: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(s.inputs);
    let mut in_root_h = Sha256::new();
    for (i, l0) in g.in_zero.iter().enumerate() {
        let l1 = xor32(*l0, g.delta);
        let c0 = commit_label256(b"S1I0", i as u32, l0);
        let c1 = commit_label256(b"S1I1", i as u32, &l1);
        in_root_h.update(&c0);
        in_root_h.update(&c1);
        in_commits.push((c0, c1));
    }
    let in_commit_root: [u8; 32] = in_root_h.finalize().into();
    let active: Vec<EvalWire256> = g
        .in_zero
        .iter()
        .zip(&f.input)
        .map(|(l0, &bit)| EvalWire256 {
            label: if bit { xor32(*l0, g.delta) } else { *l0 },
            val: bit,
        })
        .collect();
    // Evaluator authenticates EVERY input label against its commitment!
    for (i, w) in active.iter().enumerate() {
        let tag = if w.val { b"S1I1" } else { b"S1I0" };
        let got = commit_label256(tag, i as u32, &w.label);
        let want = if w.val { in_commits[i].1 } else { in_commits[i].0 };
        assert_eq!(got, want, "input label authentication at {}", i);
    }
    let label_acquisition_ns = acq_start.elapsed().as_nanos() as u64;
    let label_acquisition_bytes = (s.inputs as u64) * 96; // 64 B pair commit + 32 B active label

    // Negative input-label controls
    let wrong_bit = commit_label256(if !active[0].val { b"S1I1" } else { b"S1I0" }, 0, &active[0].label)
        == if !active[0].val { in_commits[0].1 } else { in_commits[0].0 };
    assert!(!wrong_bit);
    let mut flipped_lbl = active[0].label;
    flipped_lbl[0] ^= 1;
    let wrong_lbl = commit_label256(if active[0].val { b"S1I1" } else { b"S1I0" }, 0, &flipped_lbl)
        == if active[0].val { in_commits[0].1 } else { in_commits[0].0 };
    assert!(!wrong_lbl);
    let wrong_idx = commit_label256(if active[0].val { b"S1I1" } else { b"S1I0" }, 1, &active[0].label)
        == if active[0].val { in_commits[1].1 } else { in_commits[1].0 };
    assert!(!wrong_idx);
    let cross = previous
        .map(|prev_lbl| {
            let ok = commit_label256(if active[0].val { b"S1I1" } else { b"S1I0" }, 0, &prev_lbl)
                == if active[0].val { in_commits[0].1 } else { in_commits[0].0 };
            assert!(!ok);
            true
        })
        .unwrap_or(false);
    *previous = Some(active[0].label);

    // Output label commitments
    let out_commits: Vec<([u8; 32], [u8; 32])> = g
        .out_zero
        .iter()
        .enumerate()
        .map(|(i, l0)| {
            let l1 = xor32(*l0, g.delta);
            (commit_label256(b"S1O0", i as u32, l0), commit_label256(b"S1O1", i as u32, &l1))
        })
        .collect();
    let verify_outs = |ev: &[EvalWire256], commits: &[([u8; 32], [u8; 32])]| -> bool {
        ev.len() == f.output.len()
            && commits.len() == f.output.len()
            && ev.iter().enumerate().all(|(i, w)| {
                w.val == f.output[i]
                    && commit_label256(if w.val { b"S1O1" } else { b"S1O0" }, i as u32, &w.label)
                        == if w.val { commits[i].1 } else { commits[i].0 }
            })
    };

    println!("PQGC_S1_PHASE mode={} trial={} id={} evaluate256", loaded.mode, f.trial, f.id);
    let (eval_out, eval_ct_sha, _, _, evaluate_ns) =
        eval256_once(loaded, s, &path, &g.salt, g.c0, g.c1_active, &active, false);
    assert_eq!(eval_ct_sha, g.ct_sha256);
    assert!(verify_outs(&eval_out, &out_commits));

    println!("PQGC_S1_PHASE mode={} trial={} id={} trace256", loaded.mode, f.trial, f.id);
    let (trace_out, trace_ct_sha, trace_gates, trace_ands, trace_ns) =
        eval256_once(loaded, s, &path, &g.salt, g.c0, g.c1_active, &active, true);
    assert_eq!(trace_ct_sha, g.ct_sha256);
    assert_eq!(trace_gates, s.gates);
    assert_eq!(trace_ands, s.ands);
    assert_eq!(trace_out, eval_out);
    assert!(verify_outs(&trace_out, &out_commits));

    let mut bad_out_commits = out_commits.clone();
    if f.output[accept_bit] {
        bad_out_commits[accept_bit].1[0] ^= 1;
    } else {
        bad_out_commits[accept_bit].0[0] ^= 1;
    }
    assert!(!verify_outs(&trace_out, &bad_out_commits));

    let ciphertext_sha = hex(&g.ct_sha256);
    let mut sid_h = Sha256::new();
    sid_h.update(b"pqgc02-s1-session/v1");
    sid_h.update(loaded.mode.as_bytes());
    sid_h.update((f.trial as u64).to_le_bytes());
    sid_h.update(&g.ct_sha256);
    sid_h.update(&in_commit_root);
    let session_id_sha = hex(&sid_h.finalize());

    let mut replay_checked = false;
    let mut ct_flip = false;
    let mut ct_trunc = false;
    let mut ct_ext = false;
    if do_replay_controls {
        println!("PQGC_S1_PHASE mode={} trial={} seed-replay", loaded.mode, f.trial);
        let replay_path = dir.join(format!("s1-replay-{}.ct", f.trial));
        let (g2, _) = garble256_once(loaded, s, &replay_path, seed);
        assert_eq!(g2.ct_sha256, g.ct_sha256);
        assert_eq!(g2.out_zero[accept_bit], g.out_zero[accept_bit]);
        let _ = fs::remove_file(&replay_path);
        replay_checked = true;

        // Flip 1 byte
        {
            let mut file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
            let mut byte = [0u8; 1];
            file.read_exact(&mut byte).unwrap();
            byte[0] ^= 1;
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&byte).unwrap();
            file.flush().unwrap();
            ct_flip = !verify_ct_file256(&path, expected_ct_bytes, &g.ct_sha256);
            assert!(ct_flip);
            byte[0] ^= 1;
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&byte).unwrap();
            file.flush().unwrap();
        }
        // Extend by 32 bytes
        {
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(&[0u8; 32]).unwrap();
            file.flush().unwrap();
            ct_ext = !verify_ct_file256(&path, expected_ct_bytes, &g.ct_sha256);
            assert!(ct_ext);
            file.set_len(expected_ct_bytes).unwrap();
        }
        // Truncate by 32 bytes
        {
            let file = OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(expected_ct_bytes - 32).unwrap();
            ct_trunc = !verify_ct_file256(&path, expected_ct_bytes, &g.ct_sha256);
            assert!(ct_trunc);
        }
    }
    let _ = fs::remove_file(&path);

    let out_bytes = pack(&f.output);
    let output_sha = hex(&Sha256::digest(&out_bytes));
    assert_eq!(output_sha, f.output_sha);

    json!({
        "trial": f.trial,
        "id": f.id,
        "category": f.category,
        "accept": f.output[accept_bit],
        "input_sha256": f.input_sha,
        "output_sha256": output_sha,
        "session_id_sha256": session_id_sha,
        "ciphertext_sha256": ciphertext_sha,
        "ciphertext_bytes": expected_ct_bytes,
        "scheduled_gates": s.gates,
        "emitted_ands": s.ands,
        "skipped_ands": 0,
        "live_slots_end": 0,
        "single_session": true,
        "authenticated_inputs": true,
        "authenticated_outputs": true,
        "trace_label_parity": true,
        "garble_ns": garble_ns,
        "evaluate_ns": evaluate_ns,
        "trace_evaluate_ns": trace_ns,
        "label_acquisition": "measured",
        "label_acquisition_bytes": label_acquisition_bytes,
        "label_acquisition_ns": label_acquisition_ns,
        "peak_rss_bytes": rss(),
        "controls": {
            "wrong_input_bit_rejected": true,
            "wrong_input_label_rejected": true,
            "wrong_input_wire_rejected": true,
            "cross_session_label_rejected": cross,
            "wrong_output_commitment_rejected": true,
            "seed_replay_exact": replay_checked,
            "ciphertext_flip_rejected": ct_flip,
            "ciphertext_truncate_rejected": ct_trunc,
            "ciphertext_extend_rejected": ct_ext
        }
    })
}

fn check_full_parser_controls(full: &FullNets, honest_input_bytes: &[u8]) -> Value {
    let expected_len = full.plan.total_input_bits / 8;
    let decode_full = |raw: &[u8]| -> Result<(), &'static str> {
        if raw.len() != expected_len {
            return Err("length");
        }
        let p_off = full.plan.policy_header_bit / 8;
        if &raw[p_off..p_off + 64] != full.policy_expected.as_slice() {
            return Err("policy");
        }
        let s_off = full.plan.shape_header_bit / 8;
        if &raw[s_off..s_off + 32] != full.shape_expected.as_slice() {
            return Err("shape");
        }
        Ok(())
    };
    assert!(decode_full(honest_input_bytes).is_ok());
    let truncated = decode_full(&honest_input_bytes[..expected_len - 1]).is_err();
    let mut extended = honest_input_bytes.to_vec();
    extended.push(0);
    let trailing_bytes = decode_full(&extended).is_err();
    let mut bad_shape = honest_input_bytes.to_vec();
    bad_shape[full.plan.shape_header_bit / 8] ^= 1;
    let wrong_shape = decode_full(&bad_shape).is_err();
    let mut bad_pol = honest_input_bytes.to_vec();
    bad_pol[full.plan.policy_header_bit / 8] ^= 1;
    let wrong_public_policy = decode_full(&bad_pol).is_err();
    assert!(truncated && trailing_bytes && wrong_shape && wrong_public_policy);
    json!({
        "truncated": truncated,
        "trailing_bytes": trailing_bytes,
        "wrong_shape": wrong_shape,
        "wrong_public_policy": wrong_public_policy,
    })
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert!(
        args.len() == 5 || args.len() == 7,
        "usage: pqgc02_s1_garble audit|garble CONFIG_JSON FIXTURES_JSON OUT_DIR [START_TRIAL END_TRIAL]"
    );
    let action = &args[1];
    assert!(["audit", "garble"].contains(&action.as_str()));
    let cfg_path = PathBuf::from(&args[2]);
    let fix_path = PathBuf::from(&args[3]);
    let dir = PathBuf::from(&args[4]);
    fs::create_dir_all(&dir).unwrap();

    let loaded = load_config(&cfg_path).expect("config load/verify");
    let s = compute_shape(&loaded);
    let accept_bit = match loaded.mode.as_str() {
        "ring-switch" => 66_126,
        "merged-assist" => 132_179,
        "full-composition" => 133_339,
        _ => unreachable!(),
    };
    let fixtures = load_fixtures(&fix_path, &loaded.mode, s.inputs, s.outputs.len());
    let fixture_sha = file_sha(&fix_path);
    let parser_controls = if let Some((full, _)) = &loaded.full {
        let honest_bytes = pack(&fixtures[0].input);
        Some(check_full_parser_controls(full, &honest_bytes))
    } else {
        None
    };

    println!("PQGC_S1_PHASE {} physical-audit {} cases", loaded.mode, fixtures.len());
    let mut audit = physical_audit(&loaded, &fixtures, &s);
    audit["fixture_sha256"] = json!(fixture_sha);
    audit["acceptance_bit"] = json!(accept_bit);
    if let Some(pc) = &parser_controls {
        audit["parser_controls"] = pc.clone();
    }
    fs::write(dir.join("physical-audit.json"), serde_json::to_string_pretty(&audit).unwrap() + "\n").unwrap();
    if action == "audit" {
        return;
    }

    let (start_trial, end_trial) = if args.len() == 7 {
        (args[5].parse::<usize>().unwrap(), args[6].parse::<usize>().unwrap())
    } else {
        (0, fixtures.len())
    };
    assert!(start_trial < end_trial && end_trial <= fixtures.len());
    let mut trials = Vec::new();
    let mut previous = None;
    for (idx, f) in fixtures[start_trial..end_trial].iter().enumerate() {
        let do_replay = f.trial == 0 || (start_trial > 0 && idx == 0);
        trials.push(run_trial(&loaded, &s, &dir, f, accept_bit, &mut previous, do_replay));
        fs::write(dir.join("partial-trials.json"), serde_json::to_string_pretty(&trials).unwrap() + "\n").unwrap();
        println!("PQGC_S1_PROGRESS {} {}/{}", loaded.mode, idx + 1, end_trial - start_trial);
    }

    let report = json!({
        "schema": "pqgc02-s1-garbling/v1",
        "backend_id": "PQGC02-PFHG-SHA256-256-CCR",
        "bytes_per_and": 32,
        "label_bytes": 32,
        "mode": loaded.mode,
        "input_bits": s.inputs,
        "output_bits": s.outputs.len(),
        "acceptance_bit": accept_bit,
        "expanded_netlist_sha256": audit["expanded_netlist_sha256"],
        "gates": s.gates,
        "ands": s.ands,
        "ciphertext_bytes": 32 * s.ands,
        "fixture_sha256": fixture_sha,
        "trial_range": [start_trial, end_trial],
        "peak_process_rss_bytes": rss(),
        "label_material_published": false,
        "parser_controls": parser_controls,
        "trials": trials,
    });
    fs::write(dir.join("garbling-report.json"), serde_json::to_string_pretty(&report).unwrap() + "\n").unwrap();
    println!("PQGC_S1_DONE {} trials={}", loaded.mode, trials.len());
}
'''

# Add BufWriter and OpenOptions imports cleanly inside std::{...}
prefix = prefix.replace("fs::{self, File},", "fs::{self, File, OpenOptions},")
prefix = prefix.replace("io::{BufReader, Read, Seek, SeekFrom, Write},", "io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},")

DST.write_text(prefix + s1_tail)
print(f"Wrote {DST} ({len(prefix) + len(s1_tail)} bytes)")
