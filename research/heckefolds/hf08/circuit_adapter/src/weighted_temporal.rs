//! HF08 weighted coefficient DAG. The interval engine derives from frozen HF06;
//! its powers, complements and weighted coordinates are shared with the b fold.

use std::collections::BTreeMap;
use garbled_snark_verifier::CircuitContext;
use crate::{field as f, model::{Prepared, ZERO, ONE}};
use f::E;

pub const ARITHMETIC_VERSION: &str = "weighted-coefficient-dag-v1";
pub const FACTOR_POLICY: &str = "verified-operator-weighted-b-v1";
pub const ARM: &str = "compact_weighted_b_sparse";
const PERIOD_CAP: usize = crate::temporal::PERIOD_CAP;

pub fn specialization(p: &Prepared) -> serde_json::Value {
    let q = crate::temporal::minimum_period(&p.schedule);
    let zero = p.b.iter().all(|&v|v==0);
    serde_json::json!({
        "policy": FACTOR_POLICY, "arithmetic_version": ARITHMETIC_VERSION,
        "schedule_period": q, "period_cap": PERIOD_CAP,
        "operator_method": if q.is_some() {"periodic"} else {"linear"},
        "b_method": if zero {"zero"} else {"weighted_public_subvector_dag"},
        "delegated_to": if zero {Some(if q.is_some() {"compact_periodic_sparse"} else {"compact_interval_sparse"})} else {None},
        "coefficient_cube_words": p.size/p.d,
        "memoization_key": "complete_public_subvector_including_length",
    })
}

#[derive(Clone)]
struct Block { start: usize, suffix_bits: usize, prefix_weight: E }

/// Complement wires, repeated squares, and residue suffix tables are shared
/// across the intervals evaluated by one residual candidate.
pub struct Engine {
    point: Vec<E>,
    complements: Vec<E>,
    powers: Vec<E>,
    weighted: Vec<Option<E>>,
    coefficient_nodes: BTreeMap<Vec<u64>,E>,
    suffix: BTreeMap<usize, Vec<Vec<E>>>,
    prefix_blocks: BTreeMap<(usize,usize),Vec<Block>>,
}

impl Engine {
    pub fn new<C: CircuitContext>(c: &mut C, rho: E, point: &[E]) -> Self {
        assert!(!point.is_empty());
        let complements = point.iter().map(|z| f::ext_sub(c, &f::ext_const(ONE), z)).collect();
        let mut powers = vec![rho];
        for i in 1..point.len() {
            let square = f::ext_mul(c, &powers[i-1], &powers[i-1]);
            powers.push(square);
        }
        Self { point: point.to_vec(), complements, powers, weighted: vec![None;point.len()], coefficient_nodes: BTreeMap::new(), suffix: BTreeMap::new(), prefix_blocks: BTreeMap::new() }
    }

    fn weighted_coordinate<C: CircuitContext>(&mut self,c:&mut C,s:usize)->E {
        if let Some(value)=self.weighted[s] {return value;}
        let bit=self.point.len()-1-s;
        let value=f::ext_mul(c,&self.point[bit],&self.powers[s]);
        self.weighted[s]=Some(value);
        value
    }

    /// H_s(c) uses local exponents 0..2^s-1. Complete vector keys include
    /// length, so identical values at different depths cannot alias.
    fn fold<C: CircuitContext>(&mut self,c:&mut C,values:&[u64])->E {
        assert!(values.len().is_power_of_two());
        if values.iter().all(|&v|v==0) {return f::ext_const(ZERO);}
        if values.len()==1 {return f::ext_const([values[0],0,0]);}
        if let Some(value)=self.coefficient_nodes.get(values) {return *value;}
        let half=values.len()/2;
        let s=half.ilog2() as usize;
        let bit=self.point.len()-1-s;
        let left=self.fold(c,&values[..half]);
        let right=self.fold(c,&values[half..]);
        let weighted=self.weighted_coordinate(c,s);
        let value=if left==right {
            let factor=f::ext_add(c,&self.complements[bit],&weighted);
            f::ext_mul(c,&left,&factor)
        } else {
            let low=f::ext_mul(c,&self.complements[bit],&left);
            let high=f::ext_mul(c,&weighted,&right);
            f::ext_add(c,&low,&high)
        };
        self.coefficient_nodes.insert(values.to_vec(),value);
        value
    }

    pub fn coefficients<C: CircuitContext>(&mut self,c:&mut C,values:&[u64])->E {
        assert!(values.len() <= (1usize<<self.point.len()));
        let mut padded=values.to_vec();
        padded.resize(1usize<<self.point.len(),0);
        self.fold(c,&padded)
    }

    fn ensure_suffix<C: CircuitContext>(&mut self, c: &mut C, q: usize, needed: usize) {
        assert!((1..=PERIOD_CAP).contains(&q));
        let mut tables = self.suffix.remove(&q).unwrap_or_else(|| {
            let mut initial = vec![f::ext_const(ZERO);q];
            initial[0] = f::ext_const(ONE);
            vec![initial]
        });
        for s in tables.len()-1..needed {
            let bit = self.point.len()-1-s;
            let weighted_one = self.weighted_coordinate(c,s);
            let shift = (1usize << s) % q;
            let mut next = Vec::with_capacity(q);
            if q == 1 {
                let factor = f::ext_add(c,&self.complements[bit],&weighted_one);
                next.push(f::ext_mul(c,&tables[s][0],&factor));
                tables.push(next);
                continue;
            }
            for residue in 0..q {
                let left = f::ext_mul(c, &self.complements[bit], &tables[s][residue]);
                let prior = (residue + q - shift) % q;
                let right = f::ext_mul(c, &weighted_one, &tables[s][prior]);
                next.push(f::ext_add(c, &left, &right));
            }
            tables.push(next);
        }
        self.suffix.insert(q, tables);
    }

    fn blocks<C: CircuitContext>(&mut self, c: &mut C, lower: usize, upper: usize) -> Vec<Block> {
        fn visit<C: CircuitContext>(engine: &Engine, c: &mut C, lower: usize, upper: usize,
                                   start: usize, size: usize, depth: usize, prefix: E, out: &mut Vec<Block>) {
            if start >= upper || start + size <= lower { return; }
            if lower <= start && start + size <= upper {
                out.push(Block { start, suffix_bits: size.ilog2() as usize, prefix_weight: prefix });
                return;
            }
            let half = size/2;
            assert!(half > 0);
            if start < upper && start + half > lower {
                let left = f::ext_mul(c, &prefix, &engine.complements[depth]);
                visit(engine,c,lower,upper,start,half,depth+1,left,out);
            }
            if start + half < upper && start + size > lower {
                let right = f::ext_mul(c, &prefix, &engine.point[depth]);
                visit(engine,c,lower,upper,start+half,half,depth+1,right,out);
            }
        }
        let size = 1usize << self.point.len();
        assert!(lower <= upper && upper <= size);
        if let Some(blocks) = self.prefix_blocks.get(&(lower,upper)) { return blocks.clone(); }
        let mut blocks = Vec::new();
        if lower < upper {
            visit(self,c,lower,upper,0,size,0,f::ext_const(ONE),&mut blocks);
        }
        self.prefix_blocks.insert((lower,upper),blocks.clone());
        blocks
    }

    /// sum_{lower<=t<upper} rho^(t-lower) coefficient[(t-lower) mod q] chi_t.
    /// The initial power is one, including when rho is zero. Adjacent dyadic
    /// blocks update the anchor by multiplying a nonnegative repeated square.
    pub fn interval<C: CircuitContext>(&mut self, c: &mut C, lower: usize, upper: usize,
                                       coefficient: &[u64]) -> E {
        let q = coefficient.len();
        assert!((1..=PERIOD_CAP).contains(&q));
        assert!(lower <= upper && upper <= (1usize << self.point.len()));
        if lower == upper || coefficient.iter().all(|&value| value == 0) { return f::ext_const(ZERO); }
        let blocks = self.blocks(c,lower,upper);
        self.ensure_suffix(c,q,blocks.iter().map(|block| block.suffix_bits).max().unwrap_or(0));
        let tables = &self.suffix[&q];
        let mut power = f::ext_const(ONE);
        let mut value = f::ext_const(ZERO);
        for (index,block) in blocks.iter().enumerate() {
            let mut suffix = f::ext_const(ZERO);
            for residue in 0..q {
                let scalar = coefficient[(block.start-lower+residue)%q];
                if scalar == 0 { continue; }
                let term = f::ext_scale_const(c,&tables[block.suffix_bits][residue],scalar);
                suffix = f::ext_add(c,&suffix,&term);
            }
            let anchored = f::ext_mul(c,&power,&block.prefix_weight);
            let term = f::ext_mul(c,&anchored,&suffix);
            value = f::ext_add(c,&value,&term);
            if index+1 < blocks.len() {
                power = f::ext_mul(c,&power,&self.powers[block.suffix_bits]);
            }
        }
        value
    }
}

fn linear_operators<C:CircuitContext>(c:&mut C,p:&Prepared,rho:E,point:&[E])->Vec<E> {
    let mut weights=vec![f::ext_const(ONE)];
    for (level,z) in point.iter().enumerate() {
        let remaining=point.len()-level-1;
        let live=(p.n+1).div_ceil(1usize<<remaining);
        let one_minus=f::ext_sub(c,&f::ext_const(ONE),z);
        let mut next=Vec::with_capacity(live);
        for value in weights {
            if next.len()<live {next.push(f::ext_mul(c,&value,&one_minus));}
            if next.len()<live {next.push(f::ext_mul(c,&value,z));}
        }
        weights=next;
    }
    let mut result=vec![f::ext_const(ZERO);p.active.len()];
    let mut power=f::ext_const(ONE);
    for r in 1..=p.n {
        let term=f::ext_mul(c,&power,&weights[r]);
        let k=p.schedule[r-1];
        result[k]=f::ext_add(c,&result[k],&term);
        if r<p.n {power=f::ext_mul(c,&power,&rho);}
    }
    result
}

pub fn residual_sums<C:CircuitContext>(c:&mut C,p:&Prepared,rho:E,point:&[E])->(E,Vec<E>) {
    let q=crate::temporal::minimum_period(&p.schedule);
    if p.b.iter().all(|&v|v==0) {
        return crate::temporal::residual_sums(c,p,rho,point,q.is_some());
    }
    let mut engine=Engine::new(c,rho,point);
    let successor=engine.interval(c,2,p.n+2,&[1]);
    let operators=if let Some(q)=q {
        let total=engine.interval(c,1,p.n+1,&[1]);
        let mut result=vec![f::ext_const(ZERO);p.active.len()];
        let mut accounted=f::ext_const(ZERO);
        for k in 0..p.active.len()-1 {
            let mask:Vec<u64>=p.schedule[..q].iter().map(|&v|(v==k) as u64).collect();
            result[k]=engine.interval(c,1,p.n+1,&mask);
            accounted=f::ext_add(c,&accounted,&result[k]);
        }
        result[p.active.len()-1]=f::ext_sub(c,&total,&accounted);
        result
    } else {linear_operators(c,p,rho,point)};
    let previous=engine.coefficients(c,&p.b);
    (f::ext_add(c,&successor,&previous),operators)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gates::W,harness,model::{self,V}};

    fn circuit<C:CircuitContext>(c:&mut C,w:&[W],b:&[u64])->Vec<W> {
        let values:Vec<E>=w.chunks_exact(192).map(f::ext_from_bits).collect();
        let mut engine=Engine::new(c,values[0],&values[1..]);
        f::ext_le_bits(&engine.coefficients(c,b))
    }
    fn direct(b:&[u64],rho:V,point:&[V])->V {
        let mut result=ZERO;
        let mut power=ONE;
        for (j,&v) in b.iter().enumerate() {
            let mut chi=ONE;
            for (bit,&z) in point.iter().enumerate() {
                let value=if (j>>(point.len()-1-bit))&1==1 {z} else {f::esub(ONE,z)};
                chi=f::emul(chi,value);
            }
            result=f::eadd(result,f::escale(f::emul(power,chi),v));
            power=f::emul(power,rho);
        }
        result
    }
    #[test]
    fn weighted_dag_executes_zero_one_high_limbs_padding_and_repeated_blocks() {
        for b in [vec![0,0,f::P-1],vec![2,7,2,7,2,7],vec![0;6],vec![1,0,0,0,0,2],vec![2;6]] {
            let ell=(b.len()+2).next_power_of_two().ilog2() as usize;
            let point:Vec<V>=(0..ell).map(|i|[11+i as u64,13,17]).collect();
            let mut same=None;
            for rho in [ZERO,ONE,[2,3,5],[f::P-1,f::P-2,f::P-3]] {
                let bytes:Vec<u8>=std::iter::once(rho).chain(point.iter().copied()).flat_map(model::extension_bytes).collect();
                let mut counter=harness::Counter::new();
                let wires=counter.inputs(bytes.len()*8);
                let _=circuit(&mut counter,&wires,&b);
                if let Some(previous)=same {assert_eq!(counter.counts(),previous);}
                same=Some(counter.counts());
                let (out,counts)=harness::execute(harness::bits_le(&bytes),|c,w|circuit(c,w,&b));
                assert_eq!(counts,counter.counts());
                assert_eq!(harness::bytes_le(&out),model::extension_bytes(direct(&b,rho,&point)));
            }
        }
    }
    #[test]
    fn identical_public_subvectors_reuse_wires_with_depth_in_key() {
        let mut c=harness::Counter::new();
        let wires=c.inputs(4*192);
        let values:Vec<E>=wires.chunks_exact(192).map(f::ext_from_bits).collect();
        let mut e=Engine::new(&mut c,values[0],&values[1..]);
        let short=e.fold(&mut c,&[2,7]);
        let before=c.counts();
        assert_eq!(e.fold(&mut c,&[2,7]),short);
        assert_eq!(c.counts(),before);
        let long=e.fold(&mut c,&[2,7,2,7]);
        assert_ne!(short,long);
        assert!(e.coefficient_nodes.contains_key(&vec![2,7]));
        assert!(e.coefficient_nodes.contains_key(&vec![2,7,2,7]));
    }
}
