// Export exact peeled Split-A'/B' rank basis decompositions for F2 (30,805 muls!).
// Output: ./work/f2_split_rank.json
use std::fs::File;
use std::io::{BufWriter, Read, Write};

const N: usize = 16384;
const W: usize = N / 64;
const ZERO: u32 = 0xffffffff;

#[derive(Clone)]
struct Bits([u64; W]);
impl Bits {
    fn zero() -> Self { Self([0u64; W]) }
    fn set(&mut self, i: usize) { self.0[i >> 6] |= 1u64 << (i & 63); }
    fn is_zero(&self) -> bool { self.0.iter().all(|&x| x == 0) }
    fn xor_assign(&mut self, other: &Self) { for i in 0..W { self.0[i] ^= other.0[i]; } }
    fn msb(&self) -> Option<usize> {
        for i in (0..W).rev() {
            let v = self.0[i];
            if v != 0 { return Some((i << 6) + (63 - v.leading_zeros() as usize)); }
        }
        None
    }
}

fn read_dag(path: &str) -> (Vec<[u32; 2]>, Vec<u32>, Vec<u32>) {
    let mut bytes = Vec::new();
    File::open(path).unwrap().read_to_end(&mut bytes).unwrap();
    let g = u64::from_le_bytes(bytes[16..24].try_into().unwrap()) as usize;
    let mut at = 40;
    let mut gates = Vec::with_capacity(g);
    for _ in 0..g {
        let a = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let b = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
        gates.push([a, b]);
        at += 8;
    }
    let mut out_a = Vec::with_capacity(N);
    let mut out_b = Vec::with_capacity(N);
    for _ in 0..N { out_a.push(u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())); at += 4; }
    for _ in 0..N { out_b.push(u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())); at += 4; }
    (gates, out_a, out_b)
}

fn eval_dag_bitsets(gates: &[[u32; 2]], out_a: &[u32], out_b: &[u32]) -> (Vec<Bits>, Vec<Bits>) {
    let mut vals = vec![Bits::zero(); N + gates.len()];
    for i in 0..N { vals[i].set(i); }
    for (idx, &[a, b]) in gates.iter().enumerate() {
        let mut x = vals[a as usize].clone();
        x.xor_assign(&vals[b as usize]);
        vals[N + idx] = x;
    }
    let a_vecs: Vec<Bits> = out_a.iter().map(|&w| if w == ZERO { Bits::zero() } else { vals[w as usize].clone() }).collect();
    let b_vecs: Vec<Bits> = out_b.iter().map(|&w| if w == ZERO { Bits::zero() } else { vals[w as usize].clone() }).collect();
    (a_vecs, b_vecs)
}

fn transpose_bitsets(rows: &[Bits]) -> Vec<Bits> {
    let mut cols = vec![Bits::zero(); N];
    for r in 0..N {
        for w in 0..W {
            let mut x = rows[r].0[w];
            while x != 0 {
                let tz = x.trailing_zeros() as usize;
                cols[(w << 6) + tz].set(r);
                x &= x - 1;
            }
        }
    }
    cols
}

// Decompose a slice of 256 columns `cols[start..start+256]` into basis vectors and exact coefficient masks!
// Returns Vec<(col_offset_in_slice, Vec<col_offset_refs>)>:
//   sum_{j=0..255} M_col[j] * v[j] = sum_{(b, refs)} M_col[b] * (XOR_{j in refs} v[j])!
fn decompose_slice(cols: &[Bits], start: usize) -> Vec<(usize, Vec<usize>)> {
    // Basis pivot table: pivot_bit -> (basis_vec, basis_idx_in_list)
    let mut piv_vec: Vec<Option<(Bits, Vec<usize>)>> = vec![None; N];
    // For each basis element i, track which columns j express it: coeff_refs[basis_idx] = Vec<j>
    let mut basis_cols: Vec<usize> = Vec::new();
    let mut coeff_refs: Vec<Vec<usize>> = Vec::new();

    for j in 0..256 {
        let c = start + j;
        if cols[c].is_zero() { continue; }
        let mut x = cols[c].clone();
        let mut expr: Vec<usize> = Vec::new(); // sorted list of basis indices XORing to cols[c]
        let mut new_piv = None;
        while let Some(p) = x.msb() {
            if let Some((ref pv, ref pexpr)) = piv_vec[p] {
                x.xor_assign(pv);
                // symmetric diff of expr and pexpr
                for &bi in pexpr {
                    if let Some(pos) = expr.iter().position(|&z| z == bi) {
                        expr.swap_remove(pos);
                    } else {
                        expr.push(bi);
                    }
                }
            } else {
                new_piv = Some(p);
                break;
            }
        }
        if let Some(p) = new_piv {
            let bi = basis_cols.len();
            basis_cols.push(j);
            coeff_refs.push(vec![j]);
            expr.push(bi);
            piv_vec[p] = Some((x, expr));
        } else {
            // cols[c] == XOR_{bi in expr} cols[start + basis_cols[bi]]!
            for &bi in &expr {
                coeff_refs[bi].push(j);
            }
        }
    }

    // Verify exact reconstruction of all 256 columns!
    for j in 0..256 {
        let mut recon = Bits::zero();
        for (bi, &bj) in basis_cols.iter().enumerate() {
            if coeff_refs[bi].contains(&j) {
                recon.xor_assign(&cols[start + bj]);
            }
        }
        assert!(recon.0 == cols[start + j].0, "reconstruction mismatch at col {}", start + j);
    }

    basis_cols.into_iter().zip(coeff_refs.into_iter()).map(|(bj, mut refs)| {
        refs.sort();
        (bj, refs)
    }).collect()
}

fn main() {
    let plans = "./work/round0-v48-repro/plans";
    let (fg, fa, fb) = read_dag(&format!("{plans}/matrix_forward_dag.bin"));
    let (mut a_p, mut b_p) = eval_dag_bitsets(&fg, &fa, &fb);
    let pin = 11706usize;
    for &(st, ln) in &[(0usize, 256usize), (512, 512), (1024, 128)] {
        for r in st..st + ln { a_p[r] = Bits::zero(); b_p[r] = Bits::zero(); }
    }
    for &(st, ln) in &[(256usize, 256usize), (1152, 256)] {
        for r in st..st + ln { b_p[r] = Bits::zero(); }
    }
    a_p[pin] = Bits::zero(); b_p[pin] = Bits::zero();

    let ac = transpose_bitsets(&a_p);
    let bc = transpose_bitsets(&b_p);

    let mut blocks_a = Vec::with_capacity(64);
    let mut blocks_b = Vec::with_capacity(64);
    let mut tot_a = 0usize;
    let mut tot_b = 0usize;
    for g in 0..64 {
        let da = decompose_slice(&ac, 256 * g);
        let db = decompose_slice(&bc, 256 * g);
        tot_a += da.len();
        tot_b += db.len();
        blocks_a.push(da);
        blocks_b.push(db);
    }
    println!("VERIFIED exact split rank decompositions: rankA={tot_a}, rankB={tot_b}, sum={}", tot_a + tot_b);

    let f = File::create("./work/f2_split_rank.json").unwrap();
    let mut w = BufWriter::new(f);
    write!(w, "{{\"rankA\":{tot_a},\"rankB\":{tot_b},\"blocksA\":[").unwrap();
    for (g, blk) in blocks_a.iter().enumerate() {
        if g > 0 { write!(w, ",").unwrap(); }
        write!(w, "[").unwrap();
        for (i, (bj, refs)) in blk.iter().enumerate() {
            if i > 0 { write!(w, ",").unwrap(); }
            write!(w, "[{bj},[").unwrap();
            for (k, r) in refs.iter().enumerate() {
                if k > 0 { write!(w, ",").unwrap(); }
                write!(w, "{r}").unwrap();
            }
            write!(w, "]]").unwrap();
        }
        write!(w, "]").unwrap();
    }
    write!(w, "],\"blocksB\":[").unwrap();
    for (g, blk) in blocks_b.iter().enumerate() {
        if g > 0 { write!(w, ",").unwrap(); }
        write!(w, "[").unwrap();
        for (i, (bj, refs)) in blk.iter().enumerate() {
            if i > 0 { write!(w, ",").unwrap(); }
            write!(w, "[{bj},[").unwrap();
            for (k, r) in refs.iter().enumerate() {
                if k > 0 { write!(w, ",").unwrap(); }
                write!(w, "{r}").unwrap();
            }
            write!(w, "]]").unwrap();
        }
        write!(w, "]").unwrap();
    }
    writeln!(w, "]}}").unwrap();
}
