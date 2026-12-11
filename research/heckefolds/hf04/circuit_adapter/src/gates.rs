//! Constant-folded Boolean primitives over the pinned circuit compiler.
//!
//! Arithmetic conventions match integrations/bitvm3-nova/m12/gates at
//! 5b5480ec369af9284cad2b7ab029567cbe53225b. Named components normalize
//! constants and aliased inputs before the compiler's metadata pass.

use std::{collections::BTreeMap,sync::{Mutex,OnceLock}};
use garbled_snark_verifier::{CircuitContext, Gate, WireId};
use garbled_snark_verifier::circuit::{FALSE_WIRE, TRUE_WIRE};
use sha2::{Digest, Sha256};

pub type W = WireId;

pub fn xor<C: CircuitContext>(c: &mut C, a: W, b: W) -> W {
    if a == FALSE_WIRE { return b; }
    if b == FALSE_WIRE { return a; }
    if a == b { return FALSE_WIRE; }
    let out = c.issue_wire();
    c.add_gate(Gate::xor(a, b, out));
    out
}

pub fn not<C: CircuitContext>(c: &mut C, a: W) -> W {
    if a == FALSE_WIRE { TRUE_WIRE }
    else if a == TRUE_WIRE { FALSE_WIRE }
    else { xor(c, a, TRUE_WIRE) }
}

pub fn and<C: CircuitContext>(c: &mut C, a: W, b: W) -> W {
    if a == FALSE_WIRE || b == FALSE_WIRE { return FALSE_WIRE; }
    if a == TRUE_WIRE { return b; }
    if b == TRUE_WIRE || a == b { return a; }
    let out = c.issue_wire();
    c.add_gate(Gate::and(a, b, out));
    out
}

pub fn or<C: CircuitContext>(c: &mut C, a: W, b: W) -> W {
    if a == TRUE_WIRE || b == TRUE_WIRE { return TRUE_WIRE; }
    if a == FALSE_WIRE { return b; }
    if b == FALSE_WIRE || a == b { return a; }
    let t = xor(c, a, b);
    let u = and(c, a, b);
    xor(c, t, u)
}

/// Select a for false, b for true.
pub fn mux<C: CircuitContext>(c: &mut C, sel: W, a: W, b: W) -> W {
    if sel == FALSE_WIRE || a == b { return a; }
    if sel == TRUE_WIRE { return b; }
    let d = xor(c, a, b);
    let t = and(c, sel, d);
    xor(c, a, t)
}

pub fn const_bits(value: u128, len: usize) -> Vec<W> {
    (0..len).map(|i| if i < 128 && (value >> i) & 1 != 0 { TRUE_WIRE } else { FALSE_WIRE }).collect()
}

pub fn const_bytes(bytes: &[u8]) -> Vec<W> {
    bytes.iter().flat_map(|&b| const_bits(b as u128, 8)).collect()
}

fn bit(a: &[W], i: usize) -> W { a.get(i).copied().unwrap_or(FALSE_WIRE) }

/// One-AND full adder, with constant and equal-input simplifications.
pub fn full_adder<C: CircuitContext>(c: &mut C, a: W, b: W, carry: W) -> (W, W) {
    if a == b { return (carry, a); }
    if a == carry { return (b, a); }
    if b == carry { return (a, b); }
    if carry == FALSE_WIRE { return (xor(c, a, b), and(c, a, b)); }
    if a == FALSE_WIRE { return (xor(c, b, carry), and(c, b, carry)); }
    if b == FALSE_WIRE { return (xor(c, a, carry), and(c, a, carry)); }
    if carry == TRUE_WIRE {
        let t = xor(c, a, b);
        return (not(c, t), or(c, a, b));
    }
    if a == TRUE_WIRE {
        let t = xor(c, b, carry);
        return (not(c, t), or(c, b, carry));
    }
    if b == TRUE_WIRE {
        let t = xor(c, a, carry);
        return (not(c, t), or(c, a, carry));
    }
    let ac = xor(c, a, carry);
    let bc = xor(c, b, carry);
    let sum = xor(c, a, bc);
    let t = and(c, ac, bc);
    (sum, xor(c, carry, t))
}

pub fn add_c<C: CircuitContext>(c: &mut C, a: &[W], b: &[W], cin: W, len: usize, want_carry: bool) -> (Vec<W>, W) {
    let mut carry = cin;
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let x = bit(a, i);
        let y = bit(b, i);
        if i + 1 == len && !want_carry {
            let t = xor(c, x, y);
            out.push(xor(c, t, carry));
            carry = FALSE_WIRE;
        } else {
            let (s, cy) = full_adder(c, x, y, carry);
            out.push(s);
            carry = cy;
        }
    }
    (out, carry)
}

pub fn add<C: CircuitContext>(c: &mut C, a: &[W], b: &[W], len: usize) -> Vec<W> {
    add_c(c, a, b, FALSE_WIRE, len, false).0
}

/// Difference modulo 2^len, followed by a bit for a >= b.
pub fn sub<C: CircuitContext>(c: &mut C, a: &[W], b: &[W], len: usize) -> (Vec<W>, W) {
    let nb: Vec<W> = (0..len).map(|i| not(c, bit(b, i))).collect();
    add_c(c, a, &nb, TRUE_WIRE, len, true)
}

pub fn cond_sub_const<C: CircuitContext>(c: &mut C, a: &[W], value: u128, len: usize) -> Vec<W> {
    let (sub, ge) = sub(c, a, &const_bits(value, len), len);
    (0..len).map(|i| mux(c, ge, bit(a, i), sub[i])).collect()
}

pub fn equal<C: CircuitContext>(c: &mut C, a: &[W], b: &[W]) -> W {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).fold(TRUE_WIRE, |acc, (&x, &y)| {
        let d = xor(c, x, y);
        let eq = not(c, d);
        and(c, acc, eq)
    })
}

/// Normalize constants and repeated wires so the metadata and execution passes
/// compile the same specialized circuit. The key commits to that specialization.
pub fn component<C: CircuitContext>(
    c: &mut C,
    name: [u8; 8],
    inputs: &[W],
    arity: usize,
    body: impl Fn(&mut C, &[W]) -> Vec<W>,
) -> Vec<W> {
    let mut unique = Vec::new();
    let mut positions = BTreeMap::<usize, usize>::new();
    let pattern: Vec<usize> = inputs.iter().map(|&w| {
        if w == FALSE_WIRE { 0 }
        else if w == TRUE_WIRE { 1 }
        else { *positions.entry(w.0).or_insert_with(|| { unique.push(w); unique.len() + 1 }) }
    }).collect();
    let mut hash = Sha256::new();
    hash.update(b"heckefolds/hf04/component/v1");
    hash.update(name);
    hash.update((arity as u64).to_le_bytes());
    hash.update((pattern.len() as u64).to_le_bytes());
    for &p in &pattern { hash.update((p as u64).to_le_bytes()); }
    let digest = hash.finalize();
    let key: [u8; 8] = digest[..8].try_into().unwrap();
    static KEYS:OnceLock<Mutex<BTreeMap<[u8;8],[u8;32]>>>=OnceLock::new();
    let full:[u8;32]=digest.into();
    let mut keys=KEYS.get_or_init(||Mutex::new(BTreeMap::new())).lock().unwrap();
    if let Some(existing)=keys.get(&key) {assert_eq!(*existing,full,"64-bit compiler component key collision");}
    else {keys.insert(key,full);}
    drop(keys);
    c.with_named_child(key, unique, |ctx, dynamic: &Vec<W>| {
        let mapped: Vec<W> = pattern.iter().map(|&p| match p {
            0 => FALSE_WIRE,
            1 => TRUE_WIRE,
            _ => dynamic[p - 2],
        }).collect();
        let out = body(ctx, &mapped);
        assert_eq!(out.len(), arity);
        // The upstream metadata pass models every child output as a fresh
        // dynamic wire. Preserve that contract during execution, including
        // constant and aliased body outputs. These explicit free copies must
        // bypass xor's constant folding and are included in gate counts.
        out.into_iter().map(|source| {
            let target=ctx.issue_wire();
            ctx.add_gate(Gate::xor(source,FALSE_WIRE,target));
            target
        }).collect()
    }, arity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::{execute,Counter};

    fn alias_outputs<C:CircuitContext>(c:&mut C,w:&[W])->Vec<W> {
        let copied=component(c,*b"aliasT01",w,3,|_,input|vec![input[0],TRUE_WIRE,input[0]]);
        let difference=xor(c,copied[0],copied[2]);
        let first=and(c,copied[0],copied[1]);
        let choice=mux(c,difference,first,w[1]);
        let live=xor(c,choice,w[1]);
        vec![difference,first,choice,live]
    }

    #[test]
    fn named_component_constant_and_alias_outputs_keep_both_passes_equal() {
        let mut counter=Counter::new();let w=counter.inputs(2);
        let _=alias_outputs(&mut counter,&w);let expected=counter.counts();
        // A second call also exercises cached output reconstruction.
        let before=counter.counts();let _=alias_outputs(&mut counter,&w);
        assert_eq!(counter.counts().minus(before),expected);
        for a in [false,true] {for b in [false,true] {
            let (output,counts)=execute(vec![a,b],alias_outputs);
            assert_eq!(output,vec![false,a,a,a^b]);
            assert_eq!(counts,expected);
        }}
    }
}
