//! Independent public specialization of operator and previous-row sums.

use std::collections::BTreeMap;
use garbled_snark_verifier::CircuitContext;
use serde::Serialize;
use crate::{field as f, model::{Prepared, ZERO, ONE}, temporal};
use f::E;

pub const ARITHMETIC_VERSION: &str = "independent-factor-temporal-v1";
pub const FACTOR_POLICY: &str = "independent_verified_periods-v1";
pub const OPERATOR_ARM: &str = "compact_periodic_operator_sparse";
pub const B_ARM: &str = "compact_periodic_b_sparse";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode { PeriodicOperator, PeriodicB }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route { Interval, Periodic, Mixed }

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FactorChoice {
    pub operator_method: &'static str,
    pub b_method: &'static str,
    pub delegated_to: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Specialization {
    pub policy: &'static str,
    pub period_cap: usize,
    pub schedule_period: Option<usize>,
    pub b_period: Option<usize>,
    pub b_all_zero: bool,
    pub candidates: BTreeMap<&'static str,FactorChoice>,
}

pub fn specialization(p: &Prepared) -> Specialization {
    let schedule_period = temporal::minimum_period(&p.schedule);
    let b_period = temporal::minimum_period(&p.b);
    let b_all_zero = p.b.iter().all(|&value| value == 0);
    let operator = if schedule_period.is_none() {
        FactorChoice {operator_method:"linear",b_method:if b_all_zero {"zero"} else {"linear"},delegated_to:Some("compact_interval_sparse")}
    } else if b_all_zero {
        FactorChoice {operator_method:"periodic",b_method:"zero",delegated_to:Some("compact_periodic_sparse")}
    } else {
        FactorChoice {operator_method:"periodic",b_method:"linear",delegated_to:None}
    };
    let previous = if b_period.is_none() || b_all_zero {
        FactorChoice {operator_method:"linear",b_method:if b_all_zero {"zero"} else {"linear"},delegated_to:Some("compact_interval_sparse")}
    } else {
        FactorChoice {operator_method:"linear",b_method:"periodic",delegated_to:None}
    };
    Specialization {
        policy:FACTOR_POLICY,period_cap:temporal::PERIOD_CAP,schedule_period,b_period,b_all_zero,
        candidates:BTreeMap::from([(OPERATOR_ARM,operator),(B_ARM,previous)]),
    }
}

pub fn route(p: &Prepared, mode: Mode) -> Route {
    let profile = specialization(p);
    let name = match mode { Mode::PeriodicOperator=>OPERATOR_ARM,Mode::PeriodicB=>B_ARM };
    match profile.candidates[name].delegated_to {
        Some("compact_interval_sparse")=>Route::Interval,
        Some("compact_periodic_sparse")=>Route::Periodic,
        None=>Route::Mixed,
        Some(_)=>unreachable!("factor policy delegates only to frozen temporal candidates"),
    }
}

/// Build only the prefix of time-basis leaves consumed by the linear term.
fn time_basis<C: CircuitContext>(c: &mut C, point: &[E], needed: usize) -> Vec<E> {
    assert!(needed > 0 && needed <= (1usize << point.len()));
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

fn periodic_operators<C: CircuitContext>(c: &mut C, p: &Prepared, engine: &mut temporal::Engine, q: usize) -> Vec<E> {
    let total = engine.interval(c,1,p.n+1,&[1]);
    let mut result = vec![f::ext_const(ZERO);p.active.len()];
    let mut accounted = f::ext_const(ZERO);
    for k in 0..p.active.len()-1 {
        let mask: Vec<u64> = p.schedule[..q].iter().map(|&index|(index==k) as u64).collect();
        result[k] = engine.interval(c,1,p.n+1,&mask);
        accounted = f::ext_add(c,&accounted,&result[k]);
    }
    result[p.active.len()-1] = f::ext_sub(c,&total,&accounted);
    result
}

fn linear_previous<C: CircuitContext>(c: &mut C, p: &Prepared, rho: E, point: &[E]) -> E {
    // Public trailing zero coefficients require no basis leaf or power update.
    let Some(last) = p.b.iter().rposition(|&value|value != 0) else { return f::ext_const(ZERO); };
    let weights = time_basis(c,point,last+1);
    let mut power = f::ext_const(ONE);
    let mut previous = f::ext_const(ZERO);
    for t in 0..=last {
        if p.b[t] != 0 {
            let weighted = f::ext_scale_const(c,&weights[t],p.b[t]);
            let term = f::ext_mul(c,&power,&weighted);
            previous = f::ext_add(c,&previous,&term);
        }
        if t < last { power = f::ext_mul(c,&power,&rho); }
    }
    previous
}

fn linear_operators<C: CircuitContext>(c: &mut C, p: &Prepared, rho: E, point: &[E]) -> Vec<E> {
    let weights = time_basis(c,point,p.n+1);
    let mut result = vec![f::ext_const(ZERO);p.active.len()];
    let mut power = f::ext_const(ONE);
    for r in 1..=p.n {
        let action = f::ext_mul(c,&power,&weights[r]);
        let k = p.schedule[r-1];
        result[k] = f::ext_add(c,&result[k],&action);
        if r < p.n { power = f::ext_mul(c,&power,&rho); }
    }
    result
}

pub fn residual_sums<C: CircuitContext>(c: &mut C, p: &Prepared, rho: E, point: &[E], mode: Mode) -> (E,Vec<E>) {
    match route(p,mode) {
        Route::Interval=>return temporal::residual_sums(c,p,rho,point,false),
        Route::Periodic=>return temporal::residual_sums(c,p,rho,point,true),
        Route::Mixed=>{},
    }
    let profile = specialization(p);
    let mut engine = temporal::Engine::new(c,rho,point);
    let successor = engine.interval(c,2,p.n+2,&[1]);
    let (previous,by_operator) = match mode {
        Mode::PeriodicOperator=>{
            let operators = periodic_operators(c,p,&mut engine,profile.schedule_period.unwrap());
            (linear_previous(c,p,rho,point),operators)
        },
        Mode::PeriodicB=>{
            let previous = engine.interval(c,0,p.n,&p.b[..profile.b_period.unwrap()]);
            (previous,linear_operators(c,p,rho,point))
        },
    };
    (f::ext_add(c,&successor,&previous),by_operator)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gates::W,harness,model::{self,PublicPlanRequest,Statement,V}};

    fn prepared(schedule: Vec<usize>, b: Vec<u64>) -> Prepared {
        let operators = (0..=schedule.iter().copied().max().unwrap())
            .map(|i|vec![vec![(i+2).to_string()]]).collect();
        model::prepare_public_plan(PublicPlanRequest {
            schema:model::PUBLIC_PLAN_SCHEMA.into(),incoming_cursor:67,
            statement:Statement {label:"native-mixed-temporal-gadget".into(),operators,schedule,
                b:b.into_iter().map(|value|value.to_string()).collect(),initial0:vec!["0".into()],
                initial1:vec!["1".into()],terminal:vec!["2".into()]},
        }).unwrap()
    }

    fn schedule21(n: usize, rotation: usize) -> Vec<usize> {
        (0..n).map(|j|{let j=j+rotation;((j*j+3*j+j/3)%7)%2}).collect()
    }

    fn equality(index: usize, point: &[V]) -> V {
        point.iter().enumerate().fold(ONE,|value,(i,&z)|{
            let factor = if (index>>(point.len()-1-i))&1==1 {z} else {f::esub(ONE,z)};
            f::emul(value,factor)
        })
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

    fn sums_circuit<C: CircuitContext>(c: &mut C, p: &Prepared, wires: &[W], mode: Mode) -> Vec<W> {
        let values: Vec<E> = wires.chunks_exact(192).map(f::ext_from_bits).collect();
        let (common,operators) = residual_sums(c,p,values[0],&values[1..],mode);
        std::iter::once(common).chain(operators).flat_map(|value|f::ext_le_bits(&value)).collect()
    }

    #[test]
    fn independent_factor_policy_checks_all_public_entries_and_delegates_zero_b() {
        let mut late_schedule = vec![0usize;65];late_schedule[64]=1;
        let mut late_b = vec![0u64;65];late_b[64]=f::P-1;
        let periodic_b: Vec<u64> = (0..65).map(|j|[0,2,f::P-1][j%3]).collect();
        let cases = [
            (prepared(schedule21(65,0),late_b.clone()),Route::Mixed,Route::Interval),
            (prepared(late_schedule.clone(),periodic_b),Route::Interval,Route::Mixed),
            (prepared(late_schedule,late_b),Route::Interval,Route::Interval),
            (prepared(schedule21(65,7),vec![0;65]),Route::Periodic,Route::Interval),
        ];
        for (p,operator_route,b_route) in cases {
            assert_eq!(route(&p,Mode::PeriodicOperator),operator_route);
            assert_eq!(route(&p,Mode::PeriodicB),b_route);
            let profile = specialization(&p);
            assert_eq!(profile.policy,FACTOR_POLICY);
            assert_eq!(profile.period_cap,32);
            assert_eq!(profile.b_all_zero,p.b.iter().all(|&v|v==0));
        }
    }

    #[test]
    fn mixed_sums_execute_independent_periods_caps_late_values_and_noncontiguous_operators() {
        let mut late_schedule = vec![0usize;65];late_schedule[64]=1;
        let mut late_b = vec![0u64;65];late_b[64]=f::P-1;
        let period32: Vec<usize> = (0..65).map(|j|(j%32==31) as usize).collect();
        let period33: Vec<usize> = (0..65).map(|j|(j%33==32) as usize).collect();
        let b32: Vec<u64> = (0..65).map(|j|(j%32+1) as u64).collect();
        let b33: Vec<u64> = (0..65).map(|j|if j%33==32 {7} else {0}).collect();
        let cases = [
            prepared(schedule21(65,0),late_b.clone()),
            prepared(late_schedule.clone(),(0..65).map(|j|[0,2,f::P-1][j%3]).collect()),
            prepared(period32,b33),
            prepared(period33,b32.clone()),
            prepared(schedule21(65,7).into_iter().map(|k|1+3*k).collect(),b32),
            prepared(late_schedule,late_b),
            prepared(schedule21(65,0),vec![0;65]),
        ];
        for p in cases {
            let ell = (p.size/p.d).ilog2() as usize;
            let point: Vec<V> = (0..ell as u64).map(|i|[11+7*i,13+3*i,17+5*i]).collect();
            for mode in [Mode::PeriodicOperator,Mode::PeriodicB] {
                let mut public_counts = None;
                for rho in [ZERO,ONE,[2,3,5]] {
                    let bytes: Vec<u8> = std::iter::once(rho).chain(point.iter().copied()).flat_map(model::extension_bytes).collect();
                    let expected: Vec<u8> = native_sums(&p,rho,&point).into_iter().flat_map(model::extension_bytes).collect();
                    let mut counter = harness::Counter::new();
                    let wires = counter.inputs(bytes.len()*8);
                    let _ = sums_circuit(&mut counter,&p,&wires,mode);
                    let counts = counter.counts();
                    if let Some(previous) = public_counts {assert_eq!(counts,previous);}
                    public_counts = Some(counts);
                    let (output,actual) = harness::execute(harness::bits_le(&bytes),|c,w|sums_circuit(c,&p,w,mode));
                    assert_eq!(counts,actual);
                    assert_eq!(harness::bytes_le(&output),expected);
                    if route(&p,mode) != Route::Mixed {
                        let mut frozen = harness::Counter::new();
                        let wires = frozen.inputs(bytes.len()*8);
                        let values: Vec<E> = wires.chunks_exact(192).map(f::ext_from_bits).collect();
                        let _ = temporal::residual_sums(&mut frozen,&p,values[0],&values[1..],route(&p,mode)==Route::Periodic);
                        assert_eq!(counts,frozen.counts());
                        assert_eq!(counter.template_count(),frozen.template_count());
                        assert_eq!(counter.calls,frozen.calls);
                    }
                }
            }
        }
    }

    #[test]
    fn linear_previous_truncates_trailing_public_zeros_with_correct_phase() {
        let mut b = vec![0;65];b[0]=7;b[3]=f::P-1;
        let p = prepared(schedule21(65,0),b);
        let point = vec![[2,3,5];7];
        for rho in [ZERO,ONE,[f::P-1;3]] {
            let bytes: Vec<u8> = std::iter::once(rho).chain(point.iter().copied()).flat_map(model::extension_bytes).collect();
            let expected: Vec<u8> = native_sums(&p,rho,&point).into_iter().flat_map(model::extension_bytes).collect();
            let mut counter = harness::Counter::new();
            let wires = counter.inputs(bytes.len()*8);
            let _ = sums_circuit(&mut counter,&p,&wires,Mode::PeriodicOperator);
            let (output,actual) = harness::execute(harness::bits_le(&bytes),|c,w|sums_circuit(c,&p,w,Mode::PeriodicOperator));
            assert_eq!(counter.counts(),actual);
            assert_eq!(harness::bytes_le(&output),expected);
        }
    }
}
