//! Batched Bitcoin payment inclusion KoalaBear R1CS circuits for RAMZK-05.
//!
//! Supports four matched strategies on identical regtest workloads:
//! 1. `single` / `independent`: exact RAMZK-04 single-payment statement (`79` public bytes per proof).
//! 2. `combined_naive`: `B` payments in one R1CS with no header or Merkle sharing (`79 * B` public bytes).
//! 3. `shared_header`: hash each unique block header ONCE (`3 * K` SHA-256 blocks), separate per-payment
//!    Merkle branches (`32 * K + 48 * B` public bytes; topology-hiding in Full-ZK).
//! 4. `shared_merkle_multiproof`: hash each unique block header ONCE and evaluate each block's canonical
//!    deduplicated Merkle multiproof DAG ONCE with anti-CVE-2012-2459 checks (`32 * K + 48 * B` public bytes).

use p3_field::PrimeCharacteristicRing;
use serde::{Deserialize, Serialize};
use spartan_whir_ramzk06::{R1csShape, R1csWitness, engine::F};

use crate::bitcoin_tx::{
    BatchWorkloadInstance, MAX_OUTPUTS, MAX_SCRIPT_PUBKEY_LEN, MAX_SCRIPT_SIG_LEN,
    MAX_TX_BLOCKS, MAX_TX_BYTES, MIN_TX_BYTES, NodeSource, SinglePaymentWitness,
};
use crate::builder::{Bit, Builder, Byte, CONST, byte_terms, byte_val_u8, f_u32, terms};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchStrategy {
    Single,
    CombinedNaive,
    SharedHeader,
    SharedMerkleMultiproof,
}

impl BatchStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::CombinedNaive => "combined_naive",
            Self::SharedHeader => "shared_header",
            Self::SharedMerkleMultiproof => "shared_merkle_multiproof",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "single" | "independent" => Ok(Self::Single),
            "combined_naive" => Ok(Self::CombinedNaive),
            "shared_header" => Ok(Self::SharedHeader),
            "shared_merkle_multiproof" => Ok(Self::SharedMerkleMultiproof),
            other => Err(format!("unknown strategy '{other}'")),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BatchCircuitAccounting {
    pub strategy: String,
    pub topology: String,
    pub batch_size: usize,
    pub unique_blocks: usize,
    pub max_merkle_depth: usize,
    pub num_cons: usize,
    pub num_vars: usize,
    pub num_io: usize,
    pub nnz_a: usize,
    pub nnz_b: usize,
    pub nnz_c: usize,
    pub padded_cons: usize,
    pub padded_vars: usize,
    pub sha256_compression_blocks: usize,
    pub header_sha256_blocks: usize,
    pub tx_sha256_blocks: usize,
    pub merkle_sha256_blocks: usize,
    pub merkle_internal_nodes: usize,
    pub merkle_external_siblings: usize,
    pub r1cs_muls: usize,
    pub r1cs_linear_entries: usize,
    pub witness_hiding_topology_note: String,
}

/// Emit header SHA256d gadget, bind 32 public blockhash bytes, and return `header_merkle_root`.
fn emit_block_header_anchor(
    b: &mut Builder,
    header_80: &[u8; 80],
    blockhash_internal: &[u8; 32],
) -> [Byte; 32] {
    let header_bytes: [Byte; 80] = b
        .input_bytes(header_80)
        .try_into()
        .expect("80 header bytes");
    let computed_blockhash = b.sha256d_fixed(&header_bytes);
    b.bind_public_bytes(&computed_blockhash, blockhash_internal);
    header_bytes[36..68].try_into().unwrap()
}

/// Emit variable-length stripped-tx SHA256d, structural parser, and public output statement bindings.
/// Returns the computed internal `txid` (`[Byte; 32]`).
/// If `bind_block_slot` is `Some(slot)`, binds `slot` (1 public byte) before `(vout, script_len, script, amount)`.
fn emit_tx_and_output_binding(
    b: &mut Builder,
    payment: &SinglePaymentWitness,
    bind_block_slot: Option<u8>,
) -> [Byte; 32] {
    if let Some(slot) = bind_block_slot {
        let slot_byte = b.input_byte(slot);
        b.bind_public_byte(&slot_byte, slot);
    }

    let tx_len = payment.stripped_tx.len();
    let mut tx_padded_raw = [0u8; MAX_TX_BYTES];
    let copy_len = tx_len.min(MAX_TX_BYTES);
    tx_padded_raw[..copy_len].copy_from_slice(&payment.stripped_tx[..copy_len]);

    let tx_bytes: Vec<Byte> = b.input_bytes(&tx_padded_raw);
    let tx_len_byte = b.input_byte(tx_len as u8);
    let tx_len_expr = byte_terms(&tx_len_byte, F::ONE);

    let len_onehot = b.allocate_onehot(tx_len_expr.clone(), tx_len, 0, MAX_TX_BYTES + 1);
    let mut lt_bits = Vec::with_capacity(MAX_TX_BYTES + 1);
    for i in 0..=MAX_TX_BYTES {
        let lt_bit = b.allocate_bit(i < tx_len, false);
        if i == 0 {
            b.linear_zero(terms(&[
                (lt_bit, F::ONE),
                (len_onehot[0], F::ONE),
                (Bit::constant(true), -F::ONE),
            ]));
        } else {
            b.linear_zero(terms(&[
                (lt_bit, F::ONE),
                (len_onehot[i], F::ONE),
                (lt_bits[i - 1], -F::ONE),
            ]));
        }
        lt_bits.push(lt_bit);
    }

    // MIN_TX_BYTES <= tx_len <= MAX_TX_BYTES and tx_len != 64.
    b.equal_bit(lt_bits[MIN_TX_BYTES - 1], Bit::constant(true));
    b.equal_bit(len_onehot[64], Bit::constant(false));
    for i in 0..MAX_TX_BYTES {
        b.constrain(
            terms(&[(Bit::constant(true), F::ONE), (lt_bits[i], -F::ONE)]),
            byte_terms(&tx_bytes[i], F::ONE),
            vec![],
        );
    }

    let use_3_blocks = lt_bits[119];
    let len_hi_val = ((tx_len * 8) >> 8) as u8;
    let len_lo_val = ((tx_len * 8) & 0xff) as u8;
    let mut len_hi_expr = Vec::new();
    for k in 0..3 {
        if let Some(t) = tx_len_byte[5 + k].term(f_u32(1 << k)) {
            len_hi_expr.push(t);
        }
    }
    let mut len_lo_expr = Vec::new();
    for k in 0..5 {
        if let Some(t) = tx_len_byte[k].term(f_u32(1 << (k + 3))) {
            len_lo_expr.push(t);
        }
    }

    let mut sha_padded = Vec::with_capacity(MAX_TX_BLOCKS * 64);
    for i in 0..(MAX_TX_BLOCKS * 64) {
        let expected_pad_u8 = if i < tx_len {
            tx_padded_raw[i]
        } else if i == tx_len {
            0x80
        } else if !use_3_blocks.value && i == 126 {
            len_hi_val
        } else if !use_3_blocks.value && i == 127 {
            len_lo_val
        } else if use_3_blocks.value && i == 190 {
            len_hi_val
        } else if use_3_blocks.value && i == 191 {
            len_lo_val
        } else {
            0u8
        };
        let pad_byte = b.input_byte(expected_pad_u8);
        if i < MAX_TX_BYTES {
            let msg_prod = b.mul_terms(
                terms(&[(lt_bits[i], F::ONE)]),
                if lt_bits[i].value { F::ONE } else { F::ZERO },
                byte_terms(&tx_bytes[i], F::ONE),
                f_u32(tx_padded_raw[i] as u32),
            );
            let mut eq_expr = byte_terms(&pad_byte, F::ONE);
            eq_expr.push((msg_prod.wire, -F::ONE));
            eq_expr.push(len_onehot[i].term(-f_u32(128)).unwrap());
            if i == 126 {
                let f2 = b.mul_terms(
                    terms(&[(Bit::constant(true), F::ONE), (use_3_blocks, -F::ONE)]),
                    if !use_3_blocks.value { F::ONE } else { F::ZERO },
                    len_hi_expr.clone(),
                    f_u32(len_hi_val as u32),
                );
                eq_expr.push((f2.wire, -F::ONE));
            } else if i == 127 {
                let f2 = b.mul_terms(
                    terms(&[(Bit::constant(true), F::ONE), (use_3_blocks, -F::ONE)]),
                    if !use_3_blocks.value { F::ONE } else { F::ZERO },
                    len_lo_expr.clone(),
                    f_u32(len_lo_val as u32),
                );
                eq_expr.push((f2.wire, -F::ONE));
            }
            b.linear_zero(eq_expr);
        } else if i == MAX_TX_BYTES {
            let mut eq_expr = byte_terms(&pad_byte, F::ONE);
            eq_expr.push(len_onehot[MAX_TX_BYTES].term(-f_u32(128)).unwrap());
            b.linear_zero(eq_expr);
        } else if i == 190 {
            let f3 = b.mul_terms(
                terms(&[(use_3_blocks, F::ONE)]),
                if use_3_blocks.value { F::ONE } else { F::ZERO },
                len_hi_expr.clone(),
                f_u32(len_hi_val as u32),
            );
            let mut eq_expr = byte_terms(&pad_byte, F::ONE);
            eq_expr.push((f3.wire, -F::ONE));
            b.linear_zero(eq_expr);
        } else if i == 191 {
            let f3 = b.mul_terms(
                terms(&[(use_3_blocks, F::ONE)]),
                if use_3_blocks.value { F::ONE } else { F::ZERO },
                len_lo_expr.clone(),
                f_u32(len_lo_val as u32),
            );
            let mut eq_expr = byte_terms(&pad_byte, F::ONE);
            eq_expr.push((f3.wire, -F::ONE));
            b.linear_zero(eq_expr);
        } else {
            let zero_b = Builder::constant_byte(0);
            b.equal_byte(&pad_byte, &zero_b);
        }
        sha_padded.push(pad_byte);
    }

    let s0 = Builder::sha256_initial_state();
    let s1 = b.sha256_compress(s0, &sha_padded[0..64]);
    let s2 = b.sha256_compress(s1, &sha_padded[64..128]);
    let s3 = b.sha256_compress(s2, &sha_padded[128..192]);
    let digest2 = Builder::state_to_bytes(s2);
    let digest3 = Builder::state_to_bytes(s3);
    let inner_tx_digest: [Byte; 32] =
        std::array::from_fn(|i| b.choose_byte(use_3_blocks, &digest3[i], &digest2[i]));
    let txid_bytes = b.sha256_fixed(&inner_tx_digest);

    // Structural stripped-transaction parser.
    let parsed = &payment.parsed_tx;
    let num_inputs = parsed.inputs.len();
    let has_in1 = b.allocate_bit(num_inputs == 2, true);
    let mut vin_eq = byte_terms(&tx_bytes[4], F::ONE);
    vin_eq.push((CONST, -F::ONE));
    vin_eq.push(has_in1.term(-F::ONE).unwrap());
    b.linear_zero(vin_eq);

    let in0_script_len = parsed.inputs[0].script_sig_len;
    b.constrain_u8_range(
        byte_terms(&tx_bytes[41], F::ONE),
        in0_script_len as u32,
        MAX_SCRIPT_SIG_LEN as u32,
        6,
    );
    let pos_after_in0_val = 46 + in0_script_len;
    let pos_after_in0 = b.allocate_field(f_u32(pos_after_in0_val as u32));
    {
        let mut expr = byte_terms(&tx_bytes[41], F::ONE);
        expr.push((CONST, f_u32(46)));
        expr.push((pos_after_in0.wire, -F::ONE));
        b.linear_zero(expr);
    }

    let in1_script_offset_val = pos_after_in0_val + 36;
    let in1_script_len_byte = b.dynamic_read_byte(
        &tx_bytes,
        vec![(pos_after_in0.wire, F::ONE), (CONST, f_u32(36))],
        in1_script_offset_val,
        82,
        123,
    );
    let in1_script_len_raw = byte_val_u8(&in1_script_len_byte) as usize;
    let in1_script_len_eff = if has_in1.value { in1_script_len_raw } else { 0 };
    let in1_script_len_masked = b.mul_terms(
        terms(&[(has_in1, F::ONE)]),
        if has_in1.value { F::ONE } else { F::ZERO },
        byte_terms(&in1_script_len_byte, F::ONE),
        f_u32(in1_script_len_raw as u32),
    );
    b.constrain_u8_range(
        vec![(in1_script_len_masked.wire, F::ONE)],
        in1_script_len_eff as u32,
        MAX_SCRIPT_SIG_LEN as u32,
        6,
    );

    let pos_vout_count_val =
        pos_after_in0_val + if has_in1.value { 41 + in1_script_len_eff } else { 0 };
    let pos_vout_count = b.allocate_field(f_u32(pos_vout_count_val as u32));
    b.linear_zero(vec![
        (pos_after_in0.wire, F::ONE),
        has_in1.term(f_u32(41)).unwrap(),
        (in1_script_len_masked.wire, F::ONE),
        (pos_vout_count.wire, -F::ONE),
    ]);

    let vout_count_byte = b.dynamic_read_byte(
        &tx_bytes,
        vec![(pos_vout_count.wire, F::ONE)],
        pos_vout_count_val,
        0,
        MAX_TX_BYTES,
    );
    let vout_count = parsed.outputs.len();
    let vout_count_oh = b.allocate_onehot(
        byte_terms(&vout_count_byte, F::ONE),
        vout_count,
        1,
        MAX_OUTPUTS + 1,
    );
    let mut out_active = Vec::with_capacity(MAX_OUTPUTS);
    for j in 0..MAX_OUTPUTS {
        let act = b.allocate_bit(j < vout_count, false);
        let mut expr = vec![act.term(-F::ONE).unwrap()];
        for k in (j + 1)..=MAX_OUTPUTS {
            expr.push(vout_count_oh[k - 1].term(F::ONE).unwrap());
        }
        b.linear_zero(expr);
        out_active.push(act);
    }

    let mut out_starts = Vec::with_capacity(MAX_OUTPUTS + 1);
    let mut cur_out_offset_val = pos_vout_count_val + 1;
    let out0_start = b.allocate_field(f_u32(cur_out_offset_val as u32));
    b.linear_zero(vec![
        (pos_vout_count.wire, F::ONE),
        (CONST, F::ONE),
        (out0_start.wire, -F::ONE),
    ]);
    out_starts.push(out0_start);

    for j in 0..MAX_OUTPUTS {
        let act = out_active[j];
        let start_var = out_starts[j];
        let eff_len_off_val = if act.value { cur_out_offset_val + 8 } else { 0 };
        let eff_len_off = b.mul_terms(
            terms(&[(act, F::ONE)]),
            if act.value { F::ONE } else { F::ZERO },
            vec![(start_var.wire, F::ONE), (CONST, f_u32(8))],
            f_u32((cur_out_offset_val + 8) as u32),
        );
        let raw_slen_byte = b.dynamic_read_byte(
            &tx_bytes,
            vec![(eff_len_off.wire, F::ONE)],
            eff_len_off_val,
            0,
            MAX_TX_BYTES,
        );
        let raw_slen = byte_val_u8(&raw_slen_byte) as usize;
        let eff_slen_val = if act.value { raw_slen } else { 0 };
        let eff_slen = b.mul_terms(
            terms(&[(act, F::ONE)]),
            if act.value { F::ONE } else { F::ZERO },
            byte_terms(&raw_slen_byte, F::ONE),
            f_u32(raw_slen as u32),
        );
        let slen_minus_act_val = eff_slen_val.saturating_sub(act.value as usize);
        b.constrain_u8_range(
            vec![(eff_slen.wire, F::ONE), act.term(-F::ONE).unwrap()],
            slen_minus_act_val as u32,
            (MAX_SCRIPT_PUBKEY_LEN - 1) as u32,
            6,
        );
        let next_off_val = cur_out_offset_val + if act.value { 9 + eff_slen_val } else { 0 };
        let next_start = b.allocate_field(f_u32(next_off_val as u32));
        b.linear_zero(vec![
            (start_var.wire, F::ONE),
            act.term(f_u32(9)).unwrap(),
            (eff_slen.wire, F::ONE),
            (next_start.wire, -F::ONE),
        ]);
        out_starts.push(next_start);
        cur_out_offset_val = next_off_val;
    }

    {
        let mut expr = tx_len_expr;
        expr.push((out_starts[MAX_OUTPUTS].wire, -F::ONE));
        expr.push((CONST, -f_u32(4)));
        b.linear_zero(expr);
    }

    let output_index_le = payment.output_index.to_le_bytes();
    let out_idx_bytes = b.input_bytes(&output_index_le);
    b.bind_public_bytes(&out_idx_bytes, &output_index_le);
    let zero_byte = Builder::constant_byte(0);
    b.equal_byte(&out_idx_bytes[1], &zero_byte);
    b.equal_byte(&out_idx_bytes[2], &zero_byte);
    b.equal_byte(&out_idx_bytes[3], &zero_byte);

    let target_idx = payment.output_index as usize;
    let target_idx_oh = b.allocate_onehot(
        byte_terms(&out_idx_bytes[0], F::ONE),
        target_idx,
        0,
        MAX_OUTPUTS,
    );
    for j in 0..MAX_OUTPUTS {
        b.constrain(
            terms(&[(target_idx_oh[j], F::ONE)]),
            terms(&[(Bit::constant(true), F::ONE), (out_active[j], -F::ONE)]),
            vec![],
        );
    }

    let target_offset_val = parsed
        .outputs
        .get(target_idx)
        .map(|o| o.offset)
        .unwrap_or(0);
    let mut target_offset_terms = Vec::with_capacity(MAX_OUTPUTS + 1);
    for j in 0..MAX_OUTPUTS {
        let prod = b.mul_terms(
            terms(&[(target_idx_oh[j], F::ONE)]),
            if target_idx_oh[j].value { F::ONE } else { F::ZERO },
            vec![(out_starts[j].wire, F::ONE)],
            out_starts[j].value,
        );
        target_offset_terms.push((prod.wire, F::ONE));
    }
    let target_offset = b.allocate_field(f_u32(target_offset_val as u32));
    target_offset_terms.push((target_offset.wire, -F::ONE));
    b.linear_zero(target_offset_terms);

    const OUT_SLICE_LEN: usize = 8 + 1 + MAX_SCRIPT_PUBKEY_LEN;
    let mut raw_out_u8 = [0u8; OUT_SLICE_LEN];
    for d in 0..OUT_SLICE_LEN {
        if target_offset_val + d < MAX_TX_BYTES {
            raw_out_u8[d] = tx_padded_raw[target_offset_val + d];
        }
    }
    let raw_out_bytes: Vec<Byte> = b.input_bytes(&raw_out_u8);
    let target_sel = b.allocate_onehot(
        vec![(target_offset.wire, F::ONE)],
        target_offset_val,
        0,
        MAX_TX_BYTES,
    );
    const NUM_CHUNKS: usize = OUT_SLICE_LEN.div_ceil(3);
    for c in 0..NUM_CHUNKS {
        let mut expected_chunk_neg = Vec::new();
        for lane in 0..3 {
            let d = c * 3 + lane;
            if d < OUT_SLICE_LEN {
                let scale = -f_u32(1u32 << (lane * 8));
                expected_chunk_neg.extend(byte_terms(&raw_out_bytes[d], scale));
            }
        }
        for (k, &sel_bit) in target_sel.iter().enumerate() {
            let mut diff = expected_chunk_neg.clone();
            for lane in 0..3 {
                let d = c * 3 + lane;
                if d < OUT_SLICE_LEN && k + d < MAX_TX_BYTES {
                    let scale = f_u32(1u32 << (lane * 8));
                    diff.extend(byte_terms(&tx_bytes[k + d], scale));
                }
            }
            b.constrain(terms(&[(sel_bit, F::ONE)]), diff, vec![]);
        }
    }

    let script_len_byte = raw_out_bytes[8];
    b.bind_public_byte(&script_len_byte, payment.recipient_script_len);
    let slen_oh = b.allocate_onehot(
        byte_terms(&script_len_byte, F::ONE),
        payment.recipient_script_len as usize,
        1,
        MAX_SCRIPT_PUBKEY_LEN + 1,
    );
    let mut script_byte_active = Vec::with_capacity(MAX_SCRIPT_PUBKEY_LEN);
    for s in 0..MAX_SCRIPT_PUBKEY_LEN {
        let act = b.allocate_bit(s < payment.recipient_script_len as usize, false);
        let mut expr = vec![act.term(-F::ONE).unwrap()];
        for l in (s + 1)..=MAX_SCRIPT_PUBKEY_LEN {
            expr.push(slen_oh[l - 1].term(F::ONE).unwrap());
        }
        b.linear_zero(expr);
        script_byte_active.push(act);
    }

    let mut masked_script_bytes = Vec::with_capacity(MAX_SCRIPT_PUBKEY_LEN);
    for s in 0..MAX_SCRIPT_PUBKEY_LEN {
        let raw_b = raw_out_bytes[9 + s];
        let masked_b: Byte = std::array::from_fn(|bit| b.and(script_byte_active[s], raw_b[bit]));
        masked_script_bytes.push(masked_b);
    }
    b.bind_public_bytes(&masked_script_bytes, &payment.recipient_script_padded);
    b.bind_public_bytes(&raw_out_bytes[0..8], &payment.amount_sat.to_le_bytes());

    txid_bytes
}

/// Emit an individual variable-depth (`<= max_depth`) Merkle path from `txid_bytes` to `header_merkle_root`,
/// with anti-CVE-2012-2459 duplicate-right guard.
fn emit_individual_merkle_branch(
    b: &mut Builder,
    payment: &SinglePaymentWitness,
    txid_bytes: [Byte; 32],
    header_merkle_root: &[Byte; 32],
    max_depth: usize,
) {
    assert!(payment.merkle_depth <= max_depth && max_depth >= 1);
    let mut active_flags = vec![false; max_depth];
    let mut is_right_flags = vec![false; max_depth];
    let mut siblings_raw = vec![[0u8; 32]; max_depth];
    let mut idx = payment.tx_index_in_block;
    for l in 0..payment.merkle_depth {
        active_flags[l] = true;
        is_right_flags[l] = (idx & 1) == 1;
        siblings_raw[l] = payment.merkle_branch[l];
        idx >>= 1;
    }

    let merkle_active: Vec<Bit> = active_flags
        .iter()
        .map(|&v| b.allocate_bit(v, true))
        .collect();
    let merkle_is_right: Vec<Bit> = is_right_flags
        .iter()
        .map(|&v| b.allocate_bit(v, true))
        .collect();
    let merkle_siblings: Vec<[Byte; 32]> = siblings_raw
        .iter()
        .map(|s| b.input_bytes(s).try_into().unwrap())
        .collect();

    for l in 0..(max_depth - 1) {
        b.constrain(
            terms(&[(merkle_active[l + 1], F::ONE)]),
            terms(&[(Bit::constant(true), F::ONE), (merkle_active[l], -F::ONE)]),
            vec![],
        );
    }
    for l in 0..max_depth {
        b.constrain(
            terms(&[(Bit::constant(true), F::ONE), (merkle_active[l], -F::ONE)]),
            terms(&[(merkle_is_right[l], F::ONE)]),
            vec![],
        );
    }

    let mut cur = txid_bytes;
    for l in 0..max_depth {
        let eq_sib = b.bytes32_equal(&cur, &merkle_siblings[l]);
        let act_and_right = b.and(merkle_active[l], merkle_is_right[l]);
        b.constrain(
            terms(&[(act_and_right, F::ONE)]),
            terms(&[(eq_sib, F::ONE)]),
            vec![],
        );
        let mut pair = Vec::with_capacity(64);
        for i in 0..32 {
            pair.push(b.choose_byte(merkle_is_right[l], &merkle_siblings[l][i], &cur[i]));
        }
        for i in 0..32 {
            pair.push(b.choose_byte(merkle_is_right[l], &cur[i], &merkle_siblings[l][i]));
        }
        let hashed = b.sha256d_fixed(&pair);
        cur = std::array::from_fn(|i| b.choose_byte(merkle_active[l], &hashed[i], &cur[i]));
    }
    for i in 0..32 {
        b.equal_byte(&cur[i], &header_merkle_root[i]);
    }
}

/// Build an exact single-payment circuit (`79` public bytes), matching RAMZK-04 (`604,530` cons at depth 4).
pub fn build_single_payment_r1cs(
    payment: &SinglePaymentWitness,
    max_depth: usize,
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, BatchCircuitAccounting) {
    build_single_payment_r1cs_mode(payment, max_depth, true)
}

pub fn build_single_payment_r1cs_mode(
    payment: &SinglePaymentWitness,
    max_depth: usize,
    compact: bool,
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, BatchCircuitAccounting) {
    let mut b = if compact {
        Builder::new_compact()
    } else {
        Builder::new_baseline()
    };

    let h_before = b.sha256_blocks;
    let root = emit_block_header_anchor(&mut b, &payment.header_80, &payment.blockhash_internal);
    let header_sha256_blocks = b.sha256_blocks - h_before;

    let tx_before = b.sha256_blocks;
    let txid = emit_tx_and_output_binding(&mut b, payment, None);
    let tx_sha256_blocks = b.sha256_blocks - tx_before;

    let m_before = b.sha256_blocks;
    emit_individual_merkle_branch(&mut b, payment, txid, &root, max_depth);
    let merkle_sha256_blocks = b.sha256_blocks - m_before;

    let (shape, witness, public_inputs, total_sha256_blocks, _) = b.finish();
    let acc = BatchCircuitAccounting {
        strategy: "single".to_owned(),
        topology: "single".to_owned(),
        batch_size: 1,
        unique_blocks: 1,
        max_merkle_depth: max_depth,
        num_cons: shape.num_cons,
        num_vars: shape.num_vars,
        num_io: shape.num_io,
        nnz_a: shape.a.entries.len(),
        nnz_b: shape.b.entries.len(),
        nnz_c: shape.c.entries.len(),
        padded_cons: shape.num_cons.next_power_of_two(),
        padded_vars: shape.num_vars.max(shape.num_io + 1).next_power_of_two(),
        sha256_compression_blocks: total_sha256_blocks,
        header_sha256_blocks,
        tx_sha256_blocks,
        merkle_sha256_blocks,
        merkle_internal_nodes: max_depth,
        merkle_external_siblings: max_depth,
        r1cs_muls: shape.num_cons,
        r1cs_linear_entries: shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len(),
        witness_hiding_topology_note:
            "Single-payment circuit hides header preimage, tx bytes, change outputs, tx_index, and Merkle siblings under Full-ZK."
                .to_owned(),
    };
    (shape, witness, public_inputs, acc)
}

/// Build a batched payment R1CS circuit for `combined_naive`, `shared_header`, or `shared_merkle_multiproof`.
pub fn build_batch_payment_r1cs(
    instance: &BatchWorkloadInstance,
    strategy: BatchStrategy,
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, BatchCircuitAccounting) {
    build_batch_payment_r1cs_mode(instance, strategy, true)
}

pub fn build_batch_payment_r1cs_mode(
    instance: &BatchWorkloadInstance,
    strategy: BatchStrategy,
    compact: bool,
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, BatchCircuitAccounting) {
    if strategy == BatchStrategy::Single {
        assert_eq!(instance.payments.len(), 1);
        let mut res =
            build_single_payment_r1cs_mode(&instance.payments[0], instance.max_merkle_depth, compact);
        res.3.topology = instance.topology.clone();
        return res;
    }

    let mut b = if compact {
        Builder::new_compact()
    } else {
        Builder::new_baseline()
    };
    let mut header_sha256_blocks = 0usize;
    let mut tx_sha256_blocks = 0usize;
    let mut merkle_sha256_blocks = 0usize;
    let mut merkle_internal_nodes = 0usize;
    let mut merkle_external_siblings = 0usize;

    let witness_hiding_topology_note: String;

    match strategy {
        BatchStrategy::CombinedNaive => {
            for payment in &instance.payments {
                let h0 = b.sha256_blocks;
                let root =
                    emit_block_header_anchor(&mut b, &payment.header_80, &payment.blockhash_internal);
                header_sha256_blocks += b.sha256_blocks - h0;

                let t0 = b.sha256_blocks;
                let txid = emit_tx_and_output_binding(&mut b, payment, None);
                tx_sha256_blocks += b.sha256_blocks - t0;

                let m0 = b.sha256_blocks;
                emit_individual_merkle_branch(&mut b, payment, txid, &root, instance.max_merkle_depth);
                merkle_sha256_blocks += b.sha256_blocks - m0;
                merkle_internal_nodes += instance.max_merkle_depth;
                merkle_external_siblings += instance.max_merkle_depth;
            }
            witness_hiding_topology_note =
                "Combined naive proof hides all tx bytes, txids, tx positions, change outputs, and Merkle siblings under Full-ZK (no cross-payment header/Merkle sharing)."
                    .to_owned();
        }
        BatchStrategy::SharedHeader => {
            // Hash each unique block header ONCE.
            let mut block_roots = Vec::with_capacity(instance.blocks.len());
            for blk in &instance.blocks {
                let h0 = b.sha256_blocks;
                let root =
                    emit_block_header_anchor(&mut b, &blk.header_80, &blk.blockhash_internal);
                header_sha256_blocks += b.sha256_blocks - h0;
                block_roots.push(root);
            }
            // Each payment verifies its stripped tx and independent Merkle branch into its shared block root.
            for payment in &instance.payments {
                let t0 = b.sha256_blocks;
                let txid =
                    emit_tx_and_output_binding(&mut b, payment, Some(payment.block_slot as u8));
                tx_sha256_blocks += b.sha256_blocks - t0;

                let m0 = b.sha256_blocks;
                emit_individual_merkle_branch(
                    &mut b,
                    payment,
                    txid,
                    &block_roots[payment.block_slot],
                    instance.max_merkle_depth,
                );
                merkle_sha256_blocks += b.sha256_blocks - m0;
                merkle_internal_nodes += instance.max_merkle_depth;
                merkle_external_siblings += instance.max_merkle_depth;
            }
            witness_hiding_topology_note =
                "Shared-header proof hashes each unique 80B block header once; per-payment tx positions and Merkle sibling paths remain completely witness-hidden under Full-ZK."
                    .to_owned();
        }
        BatchStrategy::SharedMerkleMultiproof => {
            // Hash each unique block header ONCE.
            let mut block_roots = Vec::with_capacity(instance.blocks.len());
            for blk in &instance.blocks {
                let h0 = b.sha256_blocks;
                let root =
                    emit_block_header_anchor(&mut b, &blk.header_80, &blk.blockhash_internal);
                header_sha256_blocks += b.sha256_blocks - h0;
                block_roots.push(root);
            }
            // Parse & hash each stripped payment tx ONCE and bind its public statement.
            let mut txids = Vec::with_capacity(instance.payments.len());
            for payment in &instance.payments {
                let t0 = b.sha256_blocks;
                let txid =
                    emit_tx_and_output_binding(&mut b, payment, Some(payment.block_slot as u8));
                tx_sha256_blocks += b.sha256_blocks - t0;
                txids.push(txid);
            }
            // Evaluate each block's canonical deduplicated Merkle multiproof DAG ONCE.
            for blk in &instance.blocks {
                let m0 = b.sha256_blocks;
                let leaf_txids: Vec<[Byte; 32]> = blk
                    .payment_indices_in_batch
                    .iter()
                    .map(|&idx| txids[idx])
                    .collect();
                let ext_sibs: Vec<[Byte; 32]> = blk
                    .external_siblings
                    .iter()
                    .map(|s| b.input_bytes(s).try_into().unwrap())
                    .collect();
                merkle_external_siblings += ext_sibs.len();

                let mut node_digests: Vec<[Byte; 32]> = Vec::with_capacity(blk.nodes.len());
                for node in &blk.nodes {
                    let resolve = |src: &NodeSource, nodes: &[[Byte; 32]]| -> [Byte; 32] {
                        match *src {
                            NodeSource::Leaf(i) => leaf_txids[i],
                            NodeSource::Sibling(i) => ext_sibs[i],
                            NodeSource::Node(i) => nodes[i],
                        }
                    };
                    let left = resolve(&node.left, &node_digests);
                    let right = resolve(&node.right, &node_digests);
                    if !node.is_trailing_dup {
                        // Anti-CVE-2012-2459 guard: non-trailing sibling pair must be distinct (eq == 0).
                        let eq = b.bytes32_equal(&left, &right);
                        b.equal_bit(eq, Bit::constant(false));
                    }
                    let mut pair = Vec::with_capacity(64);
                    pair.extend_from_slice(&left);
                    pair.extend_from_slice(&right);
                    let digest = b.sha256d_fixed(&pair);
                    node_digests.push(digest);
                }
                merkle_internal_nodes += blk.nodes.len();
                let root_digest = node_digests
                    .last()
                    .expect("non-empty multiproof must produce root");
                for i in 0..32 {
                    b.equal_byte(&root_digest[i], &block_roots[blk.block_slot][i]);
                }
                merkle_sha256_blocks += b.sha256_blocks - m0;
            }
            witness_hiding_topology_note =
                "Canonical Merkle multiproof hashes each unique header and shared internal Merkle node once; Full-ZK hides all header preimages, tx bytes, txids, change outputs, and sibling hashes, while the circuit VK encodes the batch merge skeleton."
                    .to_owned();
        }
        BatchStrategy::Single => unreachable!(),
    }

    let (shape, witness, public_inputs, total_sha256_blocks, _) = b.finish();
    let acc = BatchCircuitAccounting {
        strategy: strategy.as_str().to_owned(),
        topology: instance.topology.clone(),
        batch_size: instance.batch_size,
        unique_blocks: instance.blocks.len(),
        max_merkle_depth: instance.max_merkle_depth,
        num_cons: shape.num_cons,
        num_vars: shape.num_vars,
        num_io: shape.num_io,
        nnz_a: shape.a.entries.len(),
        nnz_b: shape.b.entries.len(),
        nnz_c: shape.c.entries.len(),
        padded_cons: shape.num_cons.next_power_of_two(),
        padded_vars: shape.num_vars.max(shape.num_io + 1).next_power_of_two(),
        sha256_compression_blocks: total_sha256_blocks,
        header_sha256_blocks,
        tx_sha256_blocks,
        merkle_sha256_blocks,
        merkle_internal_nodes,
        merkle_external_siblings,
        r1cs_muls: shape.num_cons,
        r1cs_linear_entries: shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len(),
        witness_hiding_topology_note,
    };
    (shape, witness, public_inputs, acc)
}
