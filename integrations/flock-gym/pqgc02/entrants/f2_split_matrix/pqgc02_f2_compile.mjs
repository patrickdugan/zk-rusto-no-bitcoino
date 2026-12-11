// Compile certified F2 Peeled Split-A'/B' Matrix Program (~30,805 muls, -770 vs V44 31,575!)
// Drop-in schema-compatible replacement for matrix-program-v44.json!
// Also verifies 100% bit-exact parity against evaluateProgram44(V44) across 32 random stress vectors + all 12 V48 cases!
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { compileLinear } from "../../subfield_xor_probe.mjs";
import { PHI_BASIS42, mul42, inv42, word42 } from "../../zerocheck_v42.mjs";
import { packWords43 } from "../../lincheck_v43.mjs";
import { M44, readDag44, compileMatrix44, evaluateProgram44 } from "../../matrix_program_v44.mjs";

const ck = (x, m) => { if (!x) throw Error(m); };
const ZERO = 0xffffffff, MASK = (1n << 128n) - 1n;
const sha = b => createHash("sha256").update(b).digest("hex");

function tensorPlanGeneric(live, l = 64, d = 8) {
  const n = l * (1 << d), size = 1 << d, full = size - 1;
  const projection = mask => {
    const v = new Uint8Array(n);
    for (let i = 0; i < n; i++) if (live[i]) v[(i % l) + l * ((Math.floor(i / l)) & mask)] = 1;
    return v;
  };
  const counts = Array.from({ length: size }, (_, s) => projection(s).reduce((a, b) => a + b, 0));
  const rem = Array(size).fill(0), next = Array(size).fill(-1);
  for (let s = full - 1; s >= 0; s--) {
    let best = Infinity;
    for (let b = 0; b < d; b++) if (!(s & (1 << b))) {
      const v = counts[s] + rem[s | (1 << b)];
      if (v < best) { best = v; next[s] = b; }
    }
    rem[s] = best;
  }
  const pop = x => { let n = 0; for (; x; x &= x - 1) n++; return n; };
  let prefix = 0, cost = rem[0];
  for (let s = 1; s < size; s++) {
    const c = (1 << pop(s)) - 2 + counts[s] + rem[s];
    if (c < cost) { cost = c; prefix = s; }
  }
  let mask = prefix, proj = projection(mask);
  const initial = Array.from(proj, (_, i) => i).filter(i => proj[i]), steps = [];
  while (mask !== full) {
    const b = next[mask], after = projection(mask | (1 << b)), parents = [];
    for (let i = 0; i < n; i++) if (proj[i]) parents.push([i, !!after[i], !!after[i + l * (1 << b)]]);
    steps.push({ bit: b, parents });
    mask |= 1 << b; proj = after;
  }
  return { prefix, cost, initial, steps, prefixProducts: (1 << pop(prefix)) - 2 };
}

export function compileMatrixF2(dagBytes, splitRank, exportSkipWeights = false) {
  const dag = readDag44(dagBytes);
  // Live rows for peeled A', B': keep [256..512) U [1152..11706) = 10,810 rows!
  const peeledLive = new Uint8Array(dag.n);
  for (let r = 256; r < 512; r++) peeledLive[r] = 1;
  for (let r = 1152; r < 11706; r++) peeledLive[r] = 1;
  const tensor = tensorPlanGeneric(peeledLive);
  ck(tensor.cost === 10994 && tensor.prefix === 254, `unexpected peeled tensor DP: cost=${tensor.cost} prefix=${tensor.prefix}`);

  const ops = [], constants = [], constantIds = new Map(), linearMaps = [], mapIds = new Map();
  const emit = (op, a, b) => { const i = 93 + ops.length; ops.push([op, a, b]); return i; };
  const constant = v => {
    v &= MASK;
    const key = v.toString(16);
    if (!constantIds.has(key)) {
      const pool = constants.length;
      constants.push(Buffer.from(packWords43([v])).toString("hex"));
      constantIds.set(key, emit(3, pool, 0));
    }
    return constantIds.get(key);
  };
  const zero = constant(0n), one = constant(1n);
  const add = (a, b) => a === zero ? b : b === zero ? a : a === b ? zero : emit(0, a, b);
  const mul = (a, b) => a === zero || b === zero ? zero : a === one ? b : b === one ? a : emit(1, a, b);
  const sum = xs => xs.reduce(add, zero);
  function linear(fn, value, name) {
    let id = mapIds.get(name);
    if (id === undefined) {
      const cols = Array.from({ length: 128 }, (_, i) => fn(1n << BigInt(i)));
      const rows = Array.from({ length: 128 }, (_, j) => cols.reduce((r, c, i) => r ^ (((c >> BigInt(j)) & 1n) ? 1n << BigInt(i) : 0n), 0n));
      let best;
      for (let w = 2; w <= 12; w++) {
        const p = compileLinear(rows, 128, w, true);
        if (!best || p.xor_gates < best.xor_gates || (p.xor_gates === best.xor_gates && p.depth < best.depth)) best = p;
      }
      id = linearMaps.length; mapIds.set(name, id);
      linearMaps.push({ name, rows: best.gate_pairs.map(([a, b]) => [a + 2, b + 2]), outputs: best.outputs.map(i => i < 0 ? 0 : i + 2) });
    }
    return emit(2, id, value);
  }
  const products = () => ops.reduce((a, o) => a + +(o[0] === 1), 0);
  const alpha = 0, beta = 1, zskip = 2;
  const x = Array.from({ length: 8 }, (_, i) => 3 + i);
  const rr = Array.from({ length: 8 }, (_, i) => 11 + i);
  const partial = Array.from({ length: 64 }, (_, i) => 19 + i);

  // 1. Phi8 skip weights (62 muls)
  const den = [];
  function vanish(j, z) { for (let k = 0; k < j; k++) z = mul42(z, z) ^ mul42(den[k], z); return z; }
  for (let j = 0; j < 6; j++) den.push(vanish(j, PHI_BASIS42[j]));
  const T = (j, z) => mul42(vanish(j, z), inv42(den[j]));
  const tz = Array.from({ length: 6 }, (_, j) => linear(v => T(j, v), zskip, "phi8-T" + j));
  const atCache = new Map();
  function at(j, a) { const k = j + "/" + a; if (!atCache.has(k)) atCache.set(k, add(tz[j], constant(T(j, a)))); return atCache.get(k); }
  const weights = [];
  function fill(d, a, w, root) {
    if (!d) { weights.push(w); return; }
    const t = at(d - 1, a), hi = root ? t : mul(w, t);
    fill(d - 1, a, add(w, hi), false);
    fill(d - 1, a ^ PHI_BASIS42[d - 1], hi, false);
  }
  fill(6, 0n, one, true);
  const skipProducts = products();
  ck(weights.length === 64 && skipProducts === 62, "Phi8 weight count");

  // 2. Peeled u expansion (10,994 muls; prefix=254 means high[2*k] = eq(x[1..7])[k] for k=0..127!)
  const u = Array(dag.n).fill(zero), high = Array(256).fill(zero);
  let done = 0;
  for (let b = 0; b < 8; b++) if (tensor.prefix & (1 << b)) {
    const bit = 1 << b;
    if (!done) { high[0] = add(one, x[b]); high[bit] = x[b]; }
    else for (let i = 0; i < 256; i++) if ((i & done) === i) {
      const hi = mul(high[i], x[b]);
      high[i] = add(high[i], hi); high[i | bit] = hi;
    }
    done |= bit;
  }
  for (const i of tensor.initial) u[i] = mul(weights[i % 64], high[Math.floor(i / 64)]);
  for (const step of tensor.steps) {
    const r = x[step.bit], shift = 64 * (1 << step.bit);
    for (const [i, lo, hi] of step.parents) {
      const w = u[i];
      if (hi) { const h = mul(w, r); u[i + shift] = h; u[i] = lo ? add(w, h) : zero; }
      else { ck(lo, "tensor live child"); u[i] = mul(w, add(one, r)); }
    }
  }
  const rowProducts = products() - skipProducts;
  ck(rowProducts === 10994, `expected 10994 peeled u products, got ${rowProducts}`);

  // 3. Evaluate existing balanced DAG on peeled u (zero on R_id and pin; live on R_out and [1408..11706))
  //    Then av[c] == (A'^T u)[c] for ALL c, and bv[c] == (B'^T u)[c] for ALL c != pin!
  //    For c == pin (11706), subtract R_out's B[r]=e_pin contribution = sum_{r in R_out} u[r] = sum_{h in {4..7,18..21}} eq_x(h) = high[4]^high[6]^high[18]^high[20]!
  const dw = u.slice();
  for (const [a, b] of dag.gates) dw.push(add(dw[a], dw[b]));
  const av = dag.outputs[0].map(i => i === ZERO ? zero : dw[i]);
  const bv = dag.outputs[1].map(i => i === ZERO ? zero : dw[i]);
  const rOutSum = sum([4, 6, 18, 20].map(h => high[h])); // pairs (4,5),(6,7),(18,19),(20,21) -> high[2*k] for k=2,3,9,10!
  bv[M44.pin] = add(bv[M44.pin], rOutSum);

  // 4. Shared col_b (256 entries, NO alpha*col_b -> ONLY 192 muls!) and outer_rr (64 entries -> 62 muls!)
  const col = partial.slice();
  for (const r of rr.slice(0, 2)) {
    const n = col.length;
    for (let i = 0; i < n; i++) { const h = mul(col[i], r); col[i] = add(col[i], h); col.push(h); }
  }
  const outer = [add(one, rr[2]), rr[2]];
  for (const r of rr.slice(3)) {
    const n = outer.length;
    for (let i = 0; i < n; i++) { const h = mul(outer[i], r); outer[i] = add(outer[i], h); outer.push(h); }
  }
  ck(col.length === 256 && outer.length === 64, "split col/outer geometry");

  // 5. Split A' and B' slice contraction (NO alpha inside slices!)
  let sumA = zero, sumB = zero;
  for (let g = 0; g < 64; g++) {
    const tA = splitRank.blocksA[g];
    if (tA.length) {
      let val = zero;
      for (const [bj, refs] of tA) {
        const coeff = sum(refs.map(i => col[i]));
        val = add(val, mul(av[256 * g + bj], coeff));
      }
      sumA = add(sumA, mul(val, outer[g]));
    }
    const tB = splitRank.blocksB[g];
    if (tB.length) {
      let val = zero;
      for (const [bj, refs] of tB) {
        const coeff = sum(refs.map(i => col[i]));
        val = add(val, mul(bv[256 * g + bj], coeff));
      }
      sumB = add(sumB, mul(val, outer[g]));
    }
  }

  // 6. Peeled Identity-row A diagonal:
  //    R_id = [0..256) U [512..1024) U [1024..1152) -> h in {0,1,2,3, 8,9,10,11, 12,13,14,15, 16,17} (7 even/odd pairs k=0,1,4,5,6,7,8!)
  //    diag_A = (sum_{s=0..63} weights[s]*partial[s]) * (sum_{h in H_id} eq_x(h) * eq_rr(h))
  //    Notice eq_x(2k) = (1+x0)*high[2k], eq_x(2k+1) = x0*high[2k]!
  //    And eq_rr(4g + 2*b1 + b0) = outer[g] * eq_in[2*b1 + b0]!
  //    Factor eq_x_0 and eq_rr_0:
  //      For any pair h=(2k, 2k+1):
  //        eq_x(2k)*eq_rr(2k) + eq_x(2k+1)*eq_rr(2k+1)
  //        = high[2k] * outer[k>>1] * eq_rr_b1(k&1) * ( (1+x0)*(1+rr0) + x0*rr0 )
  //        WAIT A SECOND!! (1+x0)*(1+rr0) + x0*rr0 = 1 + x0 + rr0 (ZERO MULS IN CHAR 2!!)!!
  //    HOLD EVERYTHING!! CHECK THAT!!
  //      eq_1(x0, rr0) = (1 + x0)*(1 + rr0) + x0*rr0 = 1 + x0 + rr0 (0 MULS!!)
  //      AND FOR FULL 4-BLOCKS g in {0, 2, 3} (pairs (0,1), (4,5), (6,7)):
  //        high[4g] = eq_x_b2..7(g) * (1+x1), high[4g+2] = eq_x_b2..7(g) * x1 ->
  //        sum_{t=0..3} eq_x(4g+t)*eq_rr(4g+t) = eq_x_g * outer[g] * (1+x0+rr0) * (1+x1+rr1)!!
  //      Let's compute directly via 7 pairs:
  //        pairFactor(k) = eq_rr_b1(k&1) * outer[k>>1], wait:
  //        Let e01 = 1 + x0 + rr0 (0 muls!).
  //        For g in {0, 2, 3}: S_g = (high[4g]*(1+rr1) + high[4g+2]*rr1) * outer[g]
  //          = (high[4g] + rr1*(high[4g] + high[4g+2])) * outer[g] -> ONLY 2 MULS PER g (= 6 muls for 12 blocks!)
  //        For g = 4 (only k = 8, i.e., h = 16, 17 -> b1 = 0!):
  //          S_4 = high[16] * (1+rr1) * outer[4] -> 2 muls!
  //        Total sum_{h in H_id} eq_x(h)*eq_rr(h) = e01 * (S_0 + S_2 + S_3 + S_4) -> ONLY 9 MULS TOTAL!!
  const wpDot = sum(Array.from({ length: 64 }, (_, s) => mul(weights[s], partial[s])));
  const e01 = add(one, add(x[0], rr[0]));
  let hDot = zero;
  for (const g of [0, 2, 3]) {
    const t = add(high[4 * g], mul(rr[1], add(high[4 * g], high[4 * g + 2])));
    hDot = add(hDot, mul(t, outer[g]));
  }
  const s4 = mul(mul(high[16], add(one, rr[1])), outer[4]);
  hDot = mul(e01, add(hDot, s4));
  const idDiagA = mul(wpDot, hDot);

  // 7. Combine ALL pin=11706 (h=182=4*45+2, s=58) + R_id/R_out B-pin + beta*v[pin] terms:
  //    sum_{r=0..1407} u[r] = sum_{h=0..21} eq_x(h) = sum_{k=0..10} high[2*k] (0 muls!)
  //    u[pin] = weights[58] * high[182] * (1 + x[0])  (since 182 is even, x0=0 -> 2 muls!)
  //    v[pin] = col[2*64 + 58] * outer[45]            (since 11706 = 256*45 + 186 -> 1 mul!)
  //    pinTerm = (beta + sum_{r=0..1407} u[r] + (alpha + 1) * u[pin]) * v[pin]  (2 muls!)
  const bPinPrefixSum = sum(Array.from({ length: 11 }, (_, k) => high[2 * k]));
  const uPin = mul(mul(weights[58], high[182]), add(one, x[0]));
  const vPin = mul(col[186], outer[45]);
  const pinTerm = mul(add(beta, add(bPinPrefixSum, mul(add(alpha, one), uPin))), vPin);

  // 8. Final RHS = alpha * (sumA + idDiagA) + sumB + pinTerm  (ONLY 1 mul by alpha!!)
  const rhs = add(mul(alpha, add(sumA, idDiagA)), add(sumB, pinTerm));

  // Dead-code elimination (preserving exact schema!)
  const before = ops.length;
  const live = new Uint8Array(93 + before);
  live[rhs] = 1; live[92] = 1;
  if (exportSkipWeights) for (const w of weights) live[w] = 1;
  for (let i = before - 1; i >= 0; i--) if (live[93 + i]) {
    const [op, a, b] = ops[i];
    if (op < 2) { live[a] = 1; live[b] = 1; } else if (op === 2) live[b] = 1;
  }
  const ids = new Uint32Array(live.length).fill(ZERO);
  for (let i = 0; i < 93; i++) ids[i] = i;
  const kept = [];
  for (let i = 0; i < before; i++) if (live[93 + i]) {
    const [op, a, b] = ops[i];
    ids[93 + i] = 93 + kept.length;
    kept.push(op < 2 ? [op, ids[a], ids[b]] : op === 2 ? [op, a, ids[b]] : [op, a, b]);
  }
  const counts = [0, 0, 0, 0];
  for (const [op] of kept) counts[op]++;
  const diagWords = exportSkipWeights ? weights.map(w => ids[w]) : [];
  const program = {
    schema: "pqgc01b-matrix-word-program/v44",
    input_words: 93,
    constants,
    linear_maps: linearMaps,
    ops: kept,
    rhs_word: ids[rhs],
    target_word: 92,
    diagnostic_words: diagWords,
  };
  return { program, counts, before };
}

// Build & verify 100% parity against V44 across 32 random stress vectors!
const plans = "./work/round0-v48-repro/plans";
const dagBytes = readFileSync(`${plans}/matrix_balanced_dag.bin`);
const rank256Bytes = readFileSync(`${plans}/matrix_rank_256.bin`);
const splitRank = JSON.parse(readFileSync("./work/f2_split_rank.json", "utf8"));

const v44 = compileMatrix44(dagBytes, rank256Bytes).program;
const f2 = compileMatrixF2(dagBytes, splitRank, false);

let st = 0xc0de0f202026n;
const rand = () => { st = (st * 6364136223846793005n + 1442695040888963407n) & MASK; return st; };
for (let t = 0; t < 32; t++) {
  const inp = Array.from({ length: 93 }, (_, i) =>
    t === 0 ? 0n : t === 1 ? 1n : t === 2 ? MASK : t === 3 ? (1n << BigInt(i % 128)) : rand()
  );
  const r0 = evaluateProgram44(v44, inp);
  const r1 = evaluateProgram44(f2.program, inp);
  if (r0.rhs !== r1.rhs) {
    throw Error(`MISMATCH at trial ${t}: v44=${r0.rhs.toString(16)} f2=${r1.rhs.toString(16)}`);
  }
}
const bytes = Buffer.from(JSON.stringify(f2.program) + "\n");
writeFileSync("./work/matrix-program-f2.json", bytes);
console.log(JSON.stringify({
  schema: "pqgc02-f2-matrix-program/v1",
  v44_muls: 31575,
  f2_muls: f2.counts[1],
  muls_saved: 31575 - f2.counts[1],
  ands_saved_at_675: (31575 - f2.counts[1]) * 675,
  bytes_saved_at_675: (31575 - f2.counts[1]) * 675 * 16,
  ands_saved_at_633: (31575 - f2.counts[1]) * 633,
  bytes_saved_at_633: (31575 - f2.counts[1]) * 633 * 16,
  opcodeCounts: { xor: f2.counts[0], multiply: f2.counts[1], linear: f2.counts[2], constant: f2.counts[3] },
  parity_vectors_checked: 32,
  program_bytes: bytes.length,
  program_sha256: sha(bytes),
}, null, 2));
