//! Division-free temporal MLEs with verified finite public periods.

use std::collections::BTreeMap;
use garbled_snark_verifier::CircuitContext;
use serde::Serialize;
use crate::{field as f, model::{Prepared, ZERO, ONE}};
use f::E;

pub const PERIOD_CAP: usize = 32;
pub const ARITHMETIC_VERSION: &str = "dyadic-periodic-temporal-v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Specialization {
    pub period_cap: usize,
    pub schedule_period: Option<usize>,
    pub b_period: Option<usize>,
    pub eligible: bool,
    pub periodic_fallback_as: Option<&'static str>,
    pub period_policy: &'static str,
}

/// A finite prefix can have a period that does not divide its length. Every
/// coefficient is checked before a candidate is declared eligible.
pub fn minimum_period<T: Eq>(values: &[T]) -> Option<usize> {
    (1..=PERIOD_CAP.min(values.len()))
        .find(|&q| values.iter().enumerate().all(|(i, value)| value == &values[i % q]))
}

pub fn specialization(p: &Prepared) -> Specialization {
    let schedule_period = minimum_period(&p.schedule);
    let b_period = minimum_period(&p.b);
    let eligible = schedule_period.is_some() && b_period.is_some();
    Specialization {
        period_cap: PERIOD_CAP, schedule_period, b_period, eligible,
        periodic_fallback_as: if eligible { None } else { Some("compact_interval_sparse") },
        period_policy: "smallest_verified_finite_prefix_period",
    }
}

#[derive(Clone)]
struct Block { start: usize, suffix_bits: usize, prefix_weight: E }

/// Complement wires, repeated squares, and residue suffix tables are shared
/// across the intervals evaluated by one residual candidate.
pub struct Engine {
    point: Vec<E>,
    complements: Vec<E>,
    powers: Vec<E>,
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
        Self { point: point.to_vec(), complements, powers, suffix: BTreeMap::new(), prefix_blocks: BTreeMap::new() }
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
            let weighted_one = f::ext_mul(c, &self.point[bit], &self.powers[s]);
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

fn time_basis<C: CircuitContext>(c: &mut C, point: &[E], needed: usize) -> Vec<E> {
    let mut weights = vec![f::ext_const(ONE)];
    for (level,z) in point.iter().enumerate() {
        let remaining = point.len()-level-1;
        let live = needed.div_ceil(1usize << remaining);
        let one_minus = f::ext_sub(c,&f::ext_const(ONE),z);
        let mut next = Vec::with_capacity(live);
        for value in weights {
            if next.len() < live { next.push(f::ext_mul(c,&value,&one_minus)); }
            if next.len() < live { next.push(f::ext_mul(c,&value,z)); }
        }
        weights = next;
    }
    weights
}

pub fn residual_sums<C: CircuitContext>(c: &mut C, p: &Prepared, rho: E, point: &[E], periodic: bool) -> (E,Vec<E>) {
    let profile = specialization(p);
    // An ineligible periodic candidate takes precisely the same branch as the
    // interval candidate, preserving its complete emitted gate ledger.
    let periodic = periodic && profile.eligible;
    let mut engine = Engine::new(c,rho,point);
    let successor = engine.interval(c,2,p.n+2,&[1]);
    let mut previous = f::ext_const(ZERO);
    let mut by_operator = vec![f::ext_const(ZERO);p.active.len()];
    if periodic {
        let total = engine.interval(c,1,p.n+1,&[1]);
        let q = profile.schedule_period.unwrap();
        let mut accounted = f::ext_const(ZERO);
        for k in 0..p.active.len()-1 {
            let coefficient: Vec<u64> = p.schedule[..q].iter().map(|&index| (index==k) as u64).collect();
            by_operator[k] = engine.interval(c,1,p.n+1,&coefficient);
            accounted = f::ext_add(c,&accounted,&by_operator[k]);
        }
        by_operator[p.active.len()-1] = f::ext_sub(c,&total,&accounted);
        if p.b.iter().any(|&value| value != 0) {
            previous = engine.interval(c,0,p.n,&p.b[..profile.b_period.unwrap()]);
        }
    } else {
        let weights = time_basis(c,point,p.n+1);
        let mut power = f::ext_const(ONE);
        for r in 1..=p.n {
            let action = f::ext_mul(c,&power,&weights[r]);
            let k = p.schedule[r-1];
            by_operator[k] = f::ext_add(c,&by_operator[k],&action);
            if p.b[r-1] != 0 {
                let weighted = f::ext_scale_const(c,&weights[r-1],p.b[r-1]);
                let term = f::ext_mul(c,&power,&weighted);
                previous = f::ext_add(c,&previous,&term);
            }
            if r < p.n { power = f::ext_mul(c,&power,&rho); }
        }
    }
    (f::ext_add(c,&successor,&previous),by_operator)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gates::W,harness,model::{self,PublicPlanRequest,Statement,V}};

    fn equality(index: usize, point: &[V]) -> V {
        let mut value = ONE;
        for (i,&z) in point.iter().enumerate() {
            let factor = if (index >> (point.len()-1-i)) & 1 == 1 { z } else { f::esub(ONE,z) };
            value = f::emul(value,factor);
        }
        value
    }

    fn native_interval(rho: V, point: &[V], lower: usize, upper: usize, coefficients: &[u64]) -> V {
        let mut result = ZERO;
        let mut power = ONE;
        for t in lower..upper {
            let term = f::escale(f::emul(power,equality(t,point)),coefficients[(t-lower)%coefficients.len()]);
            result = f::eadd(result,term);
            power = f::emul(power,rho);
        }
        result
    }

    fn input_bytes(rho: V, point: &[V]) -> Vec<u8> {
        std::iter::once(rho).chain(point.iter().copied()).flat_map(model::extension_bytes).collect()
    }

    fn interval_circuit<C: CircuitContext>(c: &mut C, wires: &[W], lower: usize, upper: usize, coefficients: &[u64]) -> Vec<W> {
        let values: Vec<E> = wires.chunks_exact(192).map(f::ext_from_bits).collect();
        let mut engine = Engine::new(c,values[0],&values[1..]);
        f::ext_le_bits(&engine.interval(c,lower,upper,coefficients))
    }

    fn check_interval(rho: V, point: &[V], lower: usize, upper: usize, coefficients: &[u64]) {
        let bytes = input_bytes(rho,point);
        let mut counter = harness::Counter::new();
        let wires = counter.inputs(bytes.len()*8);
        let _ = interval_circuit(&mut counter,&wires,lower,upper,coefficients);
        let (output,actual) = harness::execute(harness::bits_le(&bytes),|c,w|interval_circuit(c,w,lower,upper,coefficients));
        assert_eq!(actual,counter.counts());
        assert_eq!(harness::bytes_le(&output),model::extension_bytes(native_interval(rho,point,lower,upper,coefficients)));
    }

    #[test]
    fn dyadic_intervals_execute_shifted_full_empty_and_residue_collisions() {
        let point: Vec<V> = (0..6).map(|i|[11+7*i,13+3*i,17+5*i]).collect();
        for rho in [ZERO,ONE,[2,3,5]] {
            for (lower,upper,coefficient) in [
                (0,64,vec![1]),(2,63,vec![1]),(1,34,vec![1,0]),
                (7,49,vec![0,1]),(0,1,vec![7,11]),(31,31,vec![1]),
            ] {
                check_interval(rho,&point,lower,upper,&coefficient);
            }
        }
        check_interval([f::P-1;3],&[ONE;6],2,63,&[1,0,5]);
    }

    fn prepared(schedule: Vec<usize>, b: Vec<u64>) -> Prepared {
        let operators = (0..=schedule.iter().copied().max().unwrap()).map(|i| vec![vec![(i+2).to_string()]]).collect();
        model::prepare_public_plan(PublicPlanRequest {
            schema:model::PUBLIC_PLAN_SCHEMA.into(),incoming_cursor:67,
            statement:Statement {label:"native-temporal-gadget".into(),operators,schedule,
                b:b.into_iter().map(|value|value.to_string()).collect(),initial0:vec!["0".into()],
                initial1:vec!["1".into()],terminal:vec!["2".into()]},
        }).unwrap()
    }

    fn native_sums(p: &Prepared, rho: V, point: &[V]) -> Vec<V> {
        let mut common = ZERO;
        let mut by_operator = vec![ZERO;p.active.len()];
        let mut power = ONE;
        for r in 1..=p.n {
            let pair = f::eadd(equality(r+1,point),f::escale(equality(r-1,point),p.b[r-1]));
            common = f::eadd(common,f::emul(power,pair));
            let k = p.schedule[r-1];
            by_operator[k] = f::eadd(by_operator[k],f::emul(power,equality(r,point)));
            power = f::emul(power,rho);
        }
        std::iter::once(common).chain(by_operator).collect()
    }

    fn sums_circuit<C: CircuitContext>(c: &mut C, p: &Prepared, wires: &[W], periodic: bool) -> Vec<W> {
        let values: Vec<E> = wires.chunks_exact(192).map(f::ext_from_bits).collect();
        let (common,by_operator) = residual_sums(c,p,values[0],&values[1..],periodic);
        std::iter::once(common).chain(by_operator).flat_map(|value|f::ext_le_bits(&value)).collect()
    }

    #[test]
    fn period_detection_scans_late_coefficients_and_respects_independent_cap() {
        assert_eq!(minimum_period(&[0,1,0,1,0]),Some(2));
        assert_eq!(minimum_period(&[0usize;65]),Some(1));
        let cap32: Vec<usize> = (0..65).map(|j|(j%32==31) as usize).collect();
        let cap33: Vec<usize> = (0..65).map(|j|(j%33==32) as usize).collect();
        assert_eq!(minimum_period(&cap32),Some(32));
        assert_eq!(minimum_period(&cap33),None);
        let mut late = vec![0usize;65];late[64]=1;
        assert_eq!(minimum_period(&late),None);
        let schedule: Vec<usize> = (0..65).map(|j| {let j=j+7;((j*j+3*j+j/3)%7)%2}).collect();
        let b: Vec<u64> = (0..65).map(|j|(j%32+1) as u64).collect();
        let p = prepared(schedule,b);
        let profile = specialization(&p);
        assert_eq!(profile.schedule_period,Some(21));
        assert_eq!(profile.b_period,Some(32));
        assert!(profile.eligible);
        assert_eq!(profile.periodic_fallback_as,None);
    }

    #[test]
    fn temporal_sums_execute_period32_rotated21_general_b_and_late_fallback() {
        let rotated21: Vec<usize> = (0..65).map(|j| {let j=j+7;((j*j+3*j+j/3)%7)%2}).collect();
        let period32: Vec<usize> = (0..65).map(|j|(j%32==31) as usize).collect();
        let period33: Vec<usize> = (0..65).map(|j|(j%33==32) as usize).collect();
        let mut late = vec![0usize;65];late[64]=1;
        let mut late_b = vec![0u64;65];late_b[64]=f::P-1;
        let cases = [
            prepared(period32,vec![0;65]),
            prepared(rotated21.clone(),(0..65).map(|j|(j%32+1) as u64).collect()),
            prepared(period33,vec![0;65]),
            prepared(late,vec![0;65]),
            prepared(rotated21,late_b),
        ];
        for p in cases {
            let ell = (p.size/p.d).ilog2() as usize;
            let point: Vec<V> = (0..ell as u64).map(|i|[11+7*i,13+3*i,17+5*i]).collect();
            let mut public_counts = None;
            for rho in [ZERO,ONE,[2,3,5]] {
                let bytes = input_bytes(rho,&point);
                let expected: Vec<u8> = native_sums(&p,rho,&point).into_iter().flat_map(model::extension_bytes).collect();
                let mut counter = harness::Counter::new();
                let wires = counter.inputs(bytes.len()*8);
                let _ = sums_circuit(&mut counter,&p,&wires,true);
                let counts = counter.counts();
                if let Some(previous) = public_counts { assert_eq!(counts,previous); }
                public_counts = Some(counts);
                let (output,actual) = harness::execute(harness::bits_le(&bytes),|c,w|sums_circuit(c,&p,w,true));
                assert_eq!(counts,actual);
                assert_eq!(harness::bytes_le(&output),expected);
                if !specialization(&p).eligible {
                    let mut fallback = harness::Counter::new();
                    let wires = fallback.inputs(bytes.len()*8);
                    let _ = sums_circuit(&mut fallback,&p,&wires,false);
                    assert_eq!(counts,fallback.counts());
                    let (output,actual) = harness::execute(harness::bits_le(&bytes),|c,w|sums_circuit(c,&p,w,false));
                    assert_eq!(counts,actual);
                    assert_eq!(harness::bytes_le(&output),expected);
                }
            }
        }
    }
}
