import { readFileSync, writeFileSync } from "node:fs";
import { compileLinear } from "../../subfield_xor_probe.mjs";

function compileAG(jsonPath, outPath, bitsN, mulRef) {
  const raw = JSON.parse(readFileSync(jsonPath, "utf8"));
  const evalRows = raw.evalRows.map(BigInt);
  const outputImages = raw.outputImages.map(BigInt);
  const blocks = raw.blocks;
  const totalSlots = evalRows.length;
  const wantAnds = raw.nonfree_ands;

  function choose(rows, n) {
    let best = null;
    for (let w = 2; w <= Math.min(n, 12); w++) {
      const p = compileLinear(rows, n, w, true);
      if (!best || p.xor_gates < best.xor_gates || (p.xor_gates === best.xor_gates && p.depth < best.depth)) best = p;
    }
    return best;
  }

  const outRows = Array.from({ length: bitsN }, (_, i) =>
    outputImages.reduce((v, o, j) => v ^ (((o >> BigInt(i)) & 1n) ? 1n << BigInt(j) : 0n), 0n)
  );
  const input = choose(evalRows, bitsN);
  const output = choose(outRows, totalSlots);
  const locals = new Map();
  const localKey = b => JSON.stringify([b.bits, b.terms]);
  for (const b of blocks) {
    if (!locals.has(localKey(b))) {
      const ir = b.terms.map(t => BigInt(t.m));
      const orr = Array.from({ length: b.bits }, (_, i) =>
        b.terms.reduce((v, t, j) => v ^ (((t.o >> i) & 1) ? 1n << BigInt(j) : 0n), 0n)
      );
      locals.set(localKey(b), { bits: b.bits, a: choose(ir, b.bits), b: choose(orr, b.terms.length), ir, orr });
    }
  }

  const gates = [];
  let zw = -1;
  const ni = 2 * bitsN;
  function gate(a, b, op) {
    const w = ni + gates.length;
    if (a < 0 || b < 0 || a >= w || b >= w) throw Error("gate topology");
    gates.push([a, b, w, op]);
    return w;
  }
  function zero() {
    if (zw < 0) zw = gate(0, 0, "XOR");
    return zw;
  }
  function apply(p, v) {
    const w = v.slice();
    for (const [a, b] of p.gate_pairs) w.push(gate(w[a], w[b], "XOR"));
    return p.outputs.map(i => (i < 0 ? zero() : w[i]));
  }

  const a = apply(input, Array.from({ length: bitsN }, (_, i) => i));
  const b = apply(input, Array.from({ length: bitsN }, (_, i) => bitsN + i));
  const products = [];
  for (const block of blocks) {
    const p = locals.get(localKey(block));
    const lo = block.offset, hi = lo + block.bits;
    const a0 = apply(p.a, a.slice(lo, hi));
    const b0 = apply(p.a, b.slice(lo, hi));
    const ands = a0.map((w, i) => gate(w, b0[i], "AND"));
    products.push(...apply(p.b, ands));
  }
  if (products.length !== totalSlots) throw Error("stage counts");
  const o = apply(output, products);
  const z = zero();
  for (const w of o) gate(w, z, "XOR");

  const bristol =
    `${gates.length} ${ni + gates.length}\n2 ${bitsN} ${bitsN}\n1 ${bitsN}\n\n` +
    gates.map(([a, b, w, op]) => `2 1 ${a} ${b} ${w} ${op}`).join("\n") + "\n";

  // Independent fresh parse + evaluation parity check!
  const lines = bristol.trimEnd().split("\n");
  const [ng, nw] = lines[0].split(" ").map(Number);
  if (nw !== ni + ng || lines[1] !== `2 ${bitsN} ${bitsN}` || lines[2] !== `1 ${bitsN}` || lines[3] !== "") throw Error("header");
  const parsed = lines.slice(4).map((l, i) => {
    const f = l.split(" "), [ga, gb, gw] = f.slice(2, 5).map(Number);
    if (f.length !== 6 || f[0] !== "2" || f[1] !== "1" || !["AND", "XOR"].includes(f[5]) || ga < 0 || gb < 0 || ga >= gw || gb >= gw || gw !== i + ni) throw Error("parse");
    return [ga, gb, gw, f[5] === "AND" ? 1 : 0];
  });
  const ands = parsed.reduce((v, r) => v + r[3], 0);
  if (ands !== wantAnds) throw Error(`AND count ${ands} != ${wantAnds}`);
  const depth = Array(ni).fill(0);
  for (const [ga, gb, gw] of parsed) depth[gw] = 1 + Math.max(depth[ga], depth[gb]);

  function evalParsed(xa, xb) {
    const v = new Uint8Array(nw);
    for (let i = 0; i < bitsN; i++) {
      v[i] = Number((xa >> BigInt(i)) & 1n);
      v[i + bitsN] = Number((xb >> BigInt(i)) & 1n);
    }
    for (const [ga, gb, gw, t] of parsed) v[gw] = t ? (v[ga] & v[gb]) : (v[ga] ^ v[gb]);
    let res = 0n;
    for (let i = 0; i < bitsN; i++) if (v[nw - bitsN + i]) res |= 1n << BigInt(i);
    return res;
  }

  const M = (1n << BigInt(bitsN)) - 1n;
  let state = 0xc0de0f1a2026n;
  const rand = () => { state = (state * 6364136223846793005n + 1442695040888963407n) & M; return state; };
  let checks = 0;
  function check(xa, xb) { if (evalParsed(xa, xb) !== mulRef(xa, xb)) throw Error("parsed parity fail"); checks++; }
  for (let i = 0; i < bitsN; i++) {
    check(rand(), rand());
    check(1n << BigInt(i), 1n << BigInt(i));
    check(1n << BigInt(i), 1n << BigInt((i * 29 + 11) % bitsN));
  }
  for (const xa of [0n, 1n, M, 1n << BigInt(bitsN - 1)]) for (const xb of [0n, 1n, M, 1n << BigInt(bitsN - 1)]) check(xa, xb);

  writeFileSync(outPath, bristol);
  const compact = p => ({ width: p.width, xors: p.xor_gates, depth: p.depth });
  return {
    schema: raw.schema,
    curve: raw.curve,
    divisor: raw.divisor || "standard",
    inputs: ni,
    outputs: bitsN,
    gates: ng,
    wires: nw,
    and_gates: ands,
    xor_gates: ng - ands,
    logic_depth: Math.max(...depth.slice(-bitsN)),
    input_map: compact(input),
    output_map: compact(output),
    parsed_evaluation_cases: checks,
    basis_pairs_certified: raw.basis_pairs_certified,
    bristol_path: outPath,
  };
}

const P128 = (1n << 128n) | 0x87n;
const M128 = (1n << 128n) - 1n;
const X_INV = (1n << 127n) | 0x43n;
function mul128(a, b) { let v = 0n; while (b) { if (b & 1n) v ^= a; b >>= 1n; a <<= 1n; if (a >> 128n) a ^= P128; } return v; }
function mul256(a, b) {
  const a0 = a & M128, a1 = a >> 128n, b0 = b & M128, b1 = b >> 128n, q = mul128(a1, b1);
  return (mul128(a0, b0) ^ (q >> 1n) ^ ((q & 1n) ? X_INV : 0n)) | ((mul128(a0, b1) ^ mul128(a1, b0) ^ q) << 128n);
}

const r128 = compileAG("./work/f1_gf128_633_exact.json", "./work/f128_ag633.bristol", 128, mul128);
const r256 = compileAG("./work/f1_gf256_1365.json", "./work/f256_ag1365.bristol", 256, mul256);
console.log(JSON.stringify({ gf128_ag633: r128, gf256_ag1365: r256 }, null, 2));
