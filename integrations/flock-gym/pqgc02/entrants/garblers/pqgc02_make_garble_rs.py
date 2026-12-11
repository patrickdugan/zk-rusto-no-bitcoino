#!/usr/bin/env python3
"""Generate pqgc02_garble.rs cleanly from pqgc01b_neon_complete_garble.rs.
Changes:
1. Dynamic parse_mul(raw) supporting any certified GF(2^128) Bristol multiplier (675, 633, etc.).
2. Dynamic prefix_v43 gate/AND count validated from NetPin.
3. Optional matrix.diagnostic_words (0 or 64 words) forwarded directly into ring_switch (276 or 340 input words) without altering any Stage 0..3 output bits.
4. Optional V37->V32 eq(alpha) weight forwarding (enforced outputs 256 or 256+128*q_l, residual inputs replacing 128*a_l alpha bits with 128*q_l weight bits) without altering any Stage 0..3 output bits.
All 10 predicates, 4 parser controls, skipped_ands==0, live_slots_end==0, and GSV-Half-Gates-AES-CCR hot loop remain 100% unchanged.
"""
from pathlib import Path

SRC = Path("../../pqgc01b_neon_complete_garble.rs")
DST = Path("./work/round0-v48-repro/trace05b/integrations/bitvm3-nova/whir-bitvm/src/bin/pqgc02_garble.rs")

src = SRC.read_text()

def replace_exact(text, old, new, label):
    n = text.count(old)
    assert n == 1, f"{label}: expected 1 match, found {n}"
    return text.replace(old, new, 1)

# 1. Dynamic parse_mul
src = replace_exact(
    src,
    """fn parse_mul(raw: &str) -> Result<MemNet, String> {
    let l: Vec<_> = raw.lines().collect();
    if l.len() != 24_028
        || l[0] != "24024 24280"
        || l[1] != "2 128 128"
        || l[2] != "1 128"
        || l[3] != ""
    {
        return Err("multiplier geometry".into());
    }
    let mut rows = Vec::with_capacity(24_024);
    let mut ands = 0;
    for (i, line) in l[4..].iter().enumerate() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.len() != 6 || f[0] != "2" || f[1] != "1" {
            return Err("multiplier row".into());
        }
        let a: usize = f[2].parse().map_err(|_| "multiplier index")?;
        let b: usize = f[3].parse().map_err(|_| "multiplier index")?;
        let c: usize = f[4].parse().map_err(|_| "multiplier index")?;
        if a >= 256 + i || b >= 256 + i || c != 256 + i || !["XOR", "AND"].contains(&f[5]) {
            return Err("multiplier topology/opcode".into());
        }
        let and = f[5] == "AND";
        ands += usize::from(and);
        rows.push(Row { a: (a + 2) as u32, b: (b + 2) as u32, and });
    }
    if ands != 675 {
        return Err("multiplier AND count".into());
    }
    Ok(MemNet { inputs: 256, outputs: (24_154..24_282).collect(), rows, ands })
}""",
    """fn parse_mul(raw: &str) -> Result<MemNet, String> {
    let l: Vec<_> = raw.lines().collect();
    if l.len() < 132 || l[1] != "2 128 128" || l[2] != "1 128" || l[3] != "" {
        return Err("multiplier geometry".into());
    }
    let hdr: Vec<_> = l[0].split_whitespace().collect();
    if hdr.len() != 2 {
        return Err("multiplier header".into());
    }
    let ng: usize = hdr[0].parse().map_err(|_| "multiplier gate count")?;
    let nw: usize = hdr[1].parse().map_err(|_| "multiplier wire count")?;
    if ng < 128 || ng > 200_000 || nw != 256 + ng || l.len() != ng + 4 {
        return Err("multiplier counts".into());
    }
    let mut rows = Vec::with_capacity(ng);
    let mut ands = 0;
    for (i, line) in l[4..].iter().enumerate() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.len() != 6 || f[0] != "2" || f[1] != "1" {
            return Err("multiplier row".into());
        }
        let a: usize = f[2].parse().map_err(|_| "multiplier index")?;
        let b: usize = f[3].parse().map_err(|_| "multiplier index")?;
        let c: usize = f[4].parse().map_err(|_| "multiplier index")?;
        if a >= 256 + i || b >= 256 + i || c != 256 + i || !["XOR", "AND"].contains(&f[5]) {
            return Err("multiplier topology/opcode".into());
        }
        let and = f[5] == "AND";
        ands += usize::from(and);
        rows.push(Row { a: (a + 2) as u32, b: (b + 2) as u32, and });
    }
    if ands == 0 || ands > 2048 {
        return Err("multiplier AND count".into());
    }
    let out_start = 2 + 256 + ng - 128;
    Ok(MemNet { inputs: 256, outputs: (out_start..out_start + 128).collect(), rows, ands })
}""",
    "parse_mul",
)

# 2. Allow 0 or 64 diagnostic_words in matrix_program
src = replace_exact(
    src,
    """    if p.schema != "pqgc01b-matrix-word-program/v44"
        || p.input_words != MATRIX_WORDS
        || p.target_word != 92
        || !p.diagnostic_words.is_empty()
    {
        return Err("matrix program schema/geometry".into());
    }
    if p.ops.len() > MAX_OPS || p.constants.len() > 128 || p.rhs_word >= MATRIX_WORDS + p.ops.len() {
        return Err("matrix program bounds".into());
    }""",
    """    if p.schema != "pqgc01b-matrix-word-program/v44"
        || p.input_words != MATRIX_WORDS
        || p.target_word != 92
        || !(p.diagnostic_words.is_empty() || p.diagnostic_words.len() == 64)
    {
        return Err("matrix program schema/geometry".into());
    }
    if p.ops.len() > MAX_OPS
        || p.constants.len() > 128
        || p.rhs_word >= MATRIX_WORDS + p.ops.len()
        || p.diagnostic_words.iter().any(|&w| w >= MATRIX_WORDS + p.ops.len())
    {
        return Err("matrix program bounds".into());
    }""",
    "parse_matrix_program",
)

# 3. load_config: dynamic prefix gate/and count, dynamic ring_switch inputs (276 + diag), validate V37->V32 forwarding
src = replace_exact(
    src,
    """    let prefix = load_net_pin(&cfg.prefix_v43)?;
    if (prefix.inputs, prefix.outputs.len(), prefix.gates, prefix.ands)
        != (PREFIX_INPUTS, PREFIX_OUTPUTS, PREFIX_GATES, PREFIX_ANDS)
    {
        return Err("prefix v43 shape".into());
    }""",
    """    let prefix = load_net_pin(&cfg.prefix_v43)?;
    if (prefix.inputs, prefix.outputs.len()) != (PREFIX_INPUTS, PREFIX_OUTPUTS) {
        return Err("prefix v43 io shape".into());
    }""",
    "load_config prefix",
)

src = replace_exact(
    src,
    """    let ring_switch = parse_stage_program(&rs_raw, "pqgc01b-ring-switch-word-program/v45", 276)?;""",
    """    let expected_rs_words = 276 + matrix.diagnostic_words.len();
    let ring_switch = parse_stage_program(&rs_raw, "pqgc01b-ring-switch-word-program/v45", expected_rs_words)?;""",
    "load_config ring_switch",
)

src = replace_exact(
    src,
    """        let enforced = plan.enforced_nets.iter().map(load_net_pin).collect::<Result<Vec<_>, _>>()?;
        let running = load_net_pin(&plan.running_net)?;
        let lane = load_net_pin(&plan.lane_net)?;
        let residual = plan.residual_nets.iter().map(load_net_pin).collect::<Result<Vec<_>, _>>()?;""",
    """        let enforced = plan.enforced_nets.iter().map(load_net_pin).collect::<Result<Vec<_>, _>>()?;
        let running = load_net_pin(&plan.running_net)?;
        let lane = load_net_pin(&plan.lane_net)?;
        let residual = plan.residual_nets.iter().map(load_net_pin).collect::<Result<Vec<_>, _>>()?;
        const Q_LVL: [usize; 3] = [119, 60, 41];
        const A_LVL: [usize; 3] = [7, 6, 6];
        for l in 0..3 {
            let e_out = enforced[l].outputs.len();
            let r_in = residual[l].inputs;
            let base_r_in = plan.residual_inputs[l].len();
            let standard = e_out == 256 && r_in == base_r_in;
            let forwarded = e_out == 256 + 128 * Q_LVL[l] && r_in == base_r_in - 128 * A_LVL[l] + 128 * Q_LVL[l];
            if !standard && !forwarded {
                return Err(format!("enforced/residual forwarding geometry mismatch at level {}", l));
            }
        }""",
    "load_config enforced/residual",
)

# 4. run_matrix returns (Vec<WireId>, Vec<WireId>) with diag_bits
src = replace_exact(
    src,
    """fn run_matrix<C: CircuitContext>(
    ctx: &mut C,
    packet: &[WireId],
    p: &MatrixProgram,
    mul: &MemNet,
) -> Vec<WireId> {""",
    """fn run_matrix<C: CircuitContext>(
    ctx: &mut C,
    packet: &[WireId],
    p: &MatrixProgram,
    mul: &MemNet,
) -> (Vec<WireId>, Vec<WireId>) {""",
    "run_matrix sig",
)

src = replace_exact(
    src,
    """    let rhs = w[p.rhs_word];
    let target = w[p.target_word];
    let eq = bits_eq(ctx, &rhs, &target);
    let mut out = vec![eq];
    out.extend(rhs);
    out
}""",
    """    let rhs = w[p.rhs_word];
    let target = w[p.target_word];
    let eq = bits_eq(ctx, &rhs, &target);
    let mut out = vec![eq];
    out.extend(rhs);
    let mut diag = Vec::with_capacity(p.diagnostic_words.len() * 128);
    for &id in &p.diagnostic_words {
        diag.extend_from_slice(&w[id]);
    }
    (out, diag)
}""",
    "run_matrix ret",
)

# 5. gather_rs_inputs appends optional diag_bits
src = replace_exact(
    src,
    """fn gather_rs_inputs<T: Copy>(ext: &[T], v44_out: &[T]) -> Vec<T> {
    let mut rs_in = Vec::with_capacity(276 * 128);""",
    """fn gather_rs_inputs<T: Copy>(ext: &[T], v44_out: &[T], diag: &[T]) -> Vec<T> {
    let mut rs_in = Vec::with_capacity(276 * 128 + diag.len());""",
    "gather_rs_inputs sig",
)

src = replace_exact(
    src,
    """    assert_eq!(rs_in.len(), 276 * 128);
    rs_in
}""",
    """    rs_in.extend_from_slice(diag);
    assert_eq!(rs_in.len(), 276 * 128 + diag.len());
    rs_in
}""",
    "gather_rs_inputs end",
)

# 6. build_circuit: use (m, m_diag), pass &m_diag to gather_rs_inputs, handle V37->V32 forwarding
src = replace_exact(
    src,
    """    let m = run_matrix(ctx, &old[MATRIX_START..MATRIX_START + 93 * 128], &loaded.matrix, &loaded.mul);
    let v44_combined = gate(ctx, old[0], m[0], true);
    let mut out = old;
    out.push(m[0]); // 65993: matrix_eq
    out.push(v44_combined); // 65994: v44_combined_accept
    out.extend_from_slice(&m[1..]); // 65995..66123: matrix_rhs
    assert_eq!(out.len(), 66_123);

    // 3. Stage 1: ring_switch
    let rs_in = gather_rs_inputs(&inputs[..PREFIX_INPUTS], &out);""",
    """    let (m, m_diag) = run_matrix(ctx, &old[MATRIX_START..MATRIX_START + 93 * 128], &loaded.matrix, &loaded.mul);
    let v44_combined = gate(ctx, old[0], m[0], true);
    let mut out = old;
    out.push(m[0]); // 65993: matrix_eq
    out.push(v44_combined); // 65994: v44_combined_accept
    out.extend_from_slice(&m[1..]); // 65995..66123: matrix_rhs
    assert_eq!(out.len(), 66_123);

    // 3. Stage 1: ring_switch
    let rs_in = gather_rs_inputs(&inputs[..PREFIX_INPUTS], &out, &m_diag);""",
    "build_circuit rs",
)

src = replace_exact(
    src,
    """    // V37 enforced sums (3 levels)
    let mut enforced_outs: Vec<Vec<WireId>> = Vec::with_capacity(3);
    for l in 0..3 {
        let key = [b'V', b'3', b'7', b'E', b'N', b'F', b'0', b'0' + l as u8];
        let inp: Vec<_> = plan.enforced_inputs[l].iter().map(|&i| v38_ns[i]).collect();
        let net = &full.enforced[l];
        let o = ctx.with_named_child(key, inp, |c, x| inline_streamed(c, x, net), 256);
        enforced_outs.push(o);
    }""",
    """    // V37 enforced sums (3 levels; optionally exporting eq(alpha) weights for V32)
    let mut enforced_outs: Vec<Vec<WireId>> = Vec::with_capacity(3);
    for l in 0..3 {
        let key = [b'V', b'3', b'7', b'E', b'N', b'F', b'0', b'0' + l as u8];
        let inp: Vec<_> = plan.enforced_inputs[l].iter().map(|&i| v38_ns[i]).collect();
        let net = &full.enforced[l];
        let n_out = net.outputs.len();
        let o = ctx.with_named_child(key, inp, |c, x| inline_streamed(c, x, net), n_out);
        enforced_outs.push(o);
    }""",
    "build_circuit v37",
)

src = replace_exact(
    src,
    """    // V32 complete induced residuals (3 levels)
    let mut res_outs: Vec<Vec<WireId>> = Vec::with_capacity(3);
    for l in 0..3 {
        let key = [b'V', b'3', b'2', b'R', b'E', b'S', b'0', b'0' + l as u8];
        let inp: Vec<_> = plan.residual_inputs[l].iter().map(|&i| v38_ns[i]).collect();
        let net = &full.residual[l];
        let o = ctx.with_named_child(key, inp, |c, x| inline_streamed(c, x, net), 2048);
        res_outs.push(o);
    }""",
    """    // V32 complete induced residuals (3 levels; optionally consuming forwarded eq(alpha) weights from V37)
    const A_LVL_BC: [usize; 3] = [7, 6, 6];
    let mut res_outs: Vec<Vec<WireId>> = Vec::with_capacity(3);
    for l in 0..3 {
        let key = [b'V', b'3', b'2', b'R', b'E', b'S', b'0', b'0' + l as u8];
        let inp: Vec<_> = if enforced_outs[l].len() > 256 {
            let mut v = Vec::with_capacity(full.residual[l].inputs);
            v.extend_from_slice(&enforced_outs[l][256..]);
            v.extend(plan.residual_inputs[l][128 * A_LVL_BC[l]..].iter().map(|&i| v38_ns[i]));
            v
        } else {
            plan.residual_inputs[l].iter().map(|&i| v38_ns[i]).collect()
        };
        let net = &full.residual[l];
        let o = ctx.with_named_child(key, inp, |c, x| inline_streamed(c, x, net), 2048);
        res_outs.push(o);
    }""",
    "build_circuit v32",
)

# 7. shape_matrix & shape_stage_word_program & compute_shape
src = replace_exact(
    src,
    """fn shape_matrix(packet: &[u32], p: &MatrixProgram, next: &mut u32, ands: &mut u64) -> Vec<u32> {
    let mut words: Vec<[u32; 128]> = packet.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
    words.reserve(p.ops.len());
    for &[op, a, b] in &p.ops {
        let w = match op {
            0 => {
                let first = *next;
                *next += 128;
                std::array::from_fn(|i| first + i as u32)
            }
            1 => {
                let first = *next;
                *next += 24_024;
                *ands += 675;
                std::array::from_fn(|i| first + 24_024 - 128 + i as u32)
            }""",
    """fn shape_matrix(packet: &[u32], p: &MatrixProgram, mul: &MemNet, next: &mut u32, ands: &mut u64) -> (Vec<u32>, Vec<u32>) {
    let mul_g = mul.rows.len() as u32;
    let mul_a = mul.ands as u64;
    let mut words: Vec<[u32; 128]> = packet.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
    words.reserve(p.ops.len());
    for &[op, a, b] in &p.ops {
        let w = match op {
            0 => {
                let first = *next;
                *next += 128;
                std::array::from_fn(|i| first + i as u32)
            }
            1 => {
                let first = *next;
                *next += mul_g;
                *ands += mul_a;
                std::array::from_fn(|i| first + mul_g - 128 + i as u32)
            }""",
    "shape_matrix head",
)

src = replace_exact(
    src,
    """    let rhs = words[p.rhs_word];
    let eq = shape_bits_eq(128, next, ands);
    let mut out = vec![eq];
    out.extend(rhs);
    out
}""",
    """    let rhs = words[p.rhs_word];
    let eq = shape_bits_eq(128, next, ands);
    let mut out = vec![eq];
    out.extend(rhs);
    let mut diag = Vec::with_capacity(p.diagnostic_words.len() * 128);
    for &id in &p.diagnostic_words {
        diag.extend_from_slice(&words[id]);
    }
    (out, diag)
}""",
    "shape_matrix tail",
)

src = replace_exact(
    src,
    """fn shape_stage_word_program(
    input_bits: &[u32],
    p: &StageWordProgram,
    next: &mut u32,
    ands: &mut u64,
) -> (Vec<u32>, Vec<[u32; 128]>) {
    let mut words: Vec<[u32; 128]> = input_bits.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
    words.reserve(p.ops.len());
    for &[op, a, b] in &p.ops {
        let w = match op {
            0 => {
                let first = *next;
                *next += 128;
                std::array::from_fn(|i| first + i as u32)
            }
            1 => {
                let first = *next;
                *next += 24_024;
                *ands += 675;
                std::array::from_fn(|i| first + 24_024 - 128 + i as u32)
            }""",
    """fn shape_stage_word_program(
    input_bits: &[u32],
    p: &StageWordProgram,
    mul: &MemNet,
    next: &mut u32,
    ands: &mut u64,
) -> (Vec<u32>, Vec<[u32; 128]>) {
    let mul_g = mul.rows.len() as u32;
    let mul_a = mul.ands as u64;
    let mut words: Vec<[u32; 128]> = input_bits.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
    words.reserve(p.ops.len());
    for &[op, a, b] in &p.ops {
        let w = match op {
            0 => {
                let first = *next;
                *next += 128;
                std::array::from_fn(|i| first + i as u32)
            }
            1 => {
                let first = *next;
                *next += mul_g;
                *ands += mul_a;
                std::array::from_fn(|i| first + mul_g - 128 + i as u32)
            }""",
    "shape_stage_word_program",
)

src = replace_exact(
    src,
    """    let m = shape_matrix(&out[MATRIX_START..MATRIX_START + 93 * 128], &loaded.matrix, &mut next, &mut ands);
    let v44_comb = next;
    next += 1;
    ands += 1;
    out.push(m[0]);
    out.push(v44_comb);
    out.extend_from_slice(&m[1..]);

    let rs_in = gather_rs_inputs(&ext[..PREFIX_INPUTS], &out);
    let (rs_eqs, rs_exp) = shape_stage_word_program(&rs_in, &loaded.ring_switch, &mut next, &mut ands);""",
    """    let (m, m_diag) = shape_matrix(&out[MATRIX_START..MATRIX_START + 93 * 128], &loaded.matrix, &loaded.mul, &mut next, &mut ands);
    let v44_comb = next;
    next += 1;
    ands += 1;
    out.push(m[0]);
    out.push(v44_comb);
    out.extend_from_slice(&m[1..]);

    let rs_in = gather_rs_inputs(&ext[..PREFIX_INPUTS], &out, &m_diag);
    let (rs_eqs, rs_exp) = shape_stage_word_program(&rs_in, &loaded.ring_switch, &loaded.mul, &mut next, &mut ands);""",
    "compute_shape rs",
)

src = replace_exact(
    src,
    """    let (ma_eqs, ma_exp) = shape_stage_word_program(&ma_in, ma_prog, &mut next, &mut ands);""",
    """    let (ma_eqs, ma_exp) = shape_stage_word_program(&ma_in, ma_prog, &loaded.mul, &mut next, &mut ands);""",
    "compute_shape ma",
)

src = replace_exact(
    src,
    """    let mut res_outs = Vec::with_capacity(3);
    for l in 0..3 {
        let inp: Vec<_> = plan.residual_inputs[l].iter().map(|&i| v38_ns[i]).collect();
        res_outs.push(shape_streamed(&full.residual[l], &inp, &mut next, &mut ands));
    }""",
    """    const A_LVL_SH: [usize; 3] = [7, 6, 6];
    let mut res_outs = Vec::with_capacity(3);
    for l in 0..3 {
        let inp: Vec<_> = if enforced_outs[l].len() > 256 {
            let mut v = Vec::with_capacity(full.residual[l].inputs);
            v.extend_from_slice(&enforced_outs[l][256..]);
            v.extend(plan.residual_inputs[l][128 * A_LVL_SH[l]..].iter().map(|&i| v38_ns[i]));
            v
        } else {
            plan.residual_inputs[l].iter().map(|&i| v38_ns[i]).collect()
        };
        res_outs.push(shape_streamed(&full.residual[l], &inp, &mut next, &mut ands));
    }""",
    "compute_shape v32",
)

# 8. audit.run_matrix & physical_audit
src = replace_exact(
    src,
    """    fn run_matrix(&mut self, packet: &[Sym], p: &MatrixProgram, mul: &MemNet) -> Vec<Sym> {""",
    """    fn run_matrix(&mut self, packet: &[Sym], p: &MatrixProgram, mul: &MemNet) -> (Vec<Sym>, Vec<Sym>) {""",
    "audit.run_matrix sig",
)

src = replace_exact(
    src,
    """        let rhs = words[p.rhs_word];
        let eq = self.bits_eq(&rhs, &words[p.target_word]);
        let mut out = vec![eq];
        out.extend(rhs);
        out
    }""",
    """        let rhs = words[p.rhs_word];
        let eq = self.bits_eq(&rhs, &words[p.target_word]);
        let mut out = vec![eq];
        out.extend(rhs);
        let mut diag = Vec::with_capacity(p.diagnostic_words.len() * 128);
        for &id in &p.diagnostic_words {
            diag.extend_from_slice(&words[id]);
        }
        (out, diag)
    }""",
    "audit.run_matrix ret",
)

src = replace_exact(
    src,
    """    let m = audit.run_matrix(&out[MATRIX_START..MATRIX_START + 93 * 128], &loaded.matrix, &loaded.mul);
    let v44_comb = audit.gate(out[0], m[0], true);
    out.push(m[0]);
    out.push(v44_comb);
    out.extend_from_slice(&m[1..]);

    let rs_in = gather_rs_inputs(&inputs[..PREFIX_INPUTS], &out);""",
    """    let (m, m_diag) = audit.run_matrix(&out[MATRIX_START..MATRIX_START + 93 * 128], &loaded.matrix, &loaded.mul);
    let v44_comb = audit.gate(out[0], m[0], true);
    out.push(m[0]);
    out.push(v44_comb);
    out.extend_from_slice(&m[1..]);

    let rs_in = gather_rs_inputs(&inputs[..PREFIX_INPUTS], &out, &m_diag);""",
    "physical_audit rs",
)

src = replace_exact(
    src,
    """        let mut res_outs = Vec::with_capacity(3);
        for l in 0..3 {
            let inp: Vec<_> = plan.residual_inputs[l].iter().map(|&i| v38_ns[i]).collect();
            res_outs.push(audit.inline_streamed(&inp, &full.residual[l]));
        }""",
    """        const A_LVL_AU: [usize; 3] = [7, 6, 6];
        let mut res_outs = Vec::with_capacity(3);
        for l in 0..3 {
            let inp: Vec<_> = if enforced_outs[l].len() > 256 {
                let mut v = Vec::with_capacity(full.residual[l].inputs);
                v.extend_from_slice(&enforced_outs[l][256..]);
                v.extend(plan.residual_inputs[l][128 * A_LVL_AU[l]..].iter().map(|&i| v38_ns[i]));
                v
            } else {
                plan.residual_inputs[l].iter().map(|&i| v38_ns[i]).collect()
            };
            res_outs.push(audit.inline_streamed(&inp, &full.residual[l]));
        }""",
    "physical_audit v32",
)

DST.write_text(src)
print(f"Wrote {DST} ({len(src)} bytes)")
