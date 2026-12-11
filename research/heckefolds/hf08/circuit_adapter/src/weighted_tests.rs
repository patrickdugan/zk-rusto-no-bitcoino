//! Independent full temporal executions beyond the period cap. These exercise
//! the HF08 engine and its sharing with weighted coefficients, including the
//! linear-operator path that bounded whole-query fixtures cannot reach.

use garbled_snark_verifier::CircuitContext;
use crate::{field as f, gates::W, harness, model::{self, Prepared, PublicPlanRequest, Statement, V, ONE, ZERO}};

fn prepared(schedule: Vec<usize>) -> Prepared {
    let n = schedule.len();
    let mut b: Vec<u64> = (0..n).map(|j| (j * j + 5 * j + 7) as u64).collect();
    b[1] = 0;
    b[2] = 0;
    b[n - 1] = f::P - 1;
    assert!(crate::temporal::minimum_period(&b).is_none());
    let operators = (0..=schedule.iter().copied().max().unwrap())
        .map(|i| vec![vec![(i + 2).to_string()]]).collect();
    model::prepare_public_plan(PublicPlanRequest {
        schema: model::PUBLIC_PLAN_SCHEMA.into(),
        incoming_cursor: 67,
        statement: Statement {
            label: "hf08-independent-temporal-n65".into(),
            operators,
            schedule,
            b: b.into_iter().map(|value| value.to_string()).collect(),
            initial0: vec!["0".into()],
            initial1: vec!["1".into()],
            terminal: vec!["2".into()],
        },
    }).unwrap()
}

/// MSB-first equality-polynomial oracle, using individual time indices.
fn equality(index: usize, point: &[V]) -> V {
    point.iter().enumerate().fold(ONE, |value, (bit, &z)| {
        let factor = if (index >> (point.len() - 1 - bit)) & 1 == 1 {
            z
        } else {
            f::esub(ONE, z)
        };
        f::emul(value, factor)
    })
}

/// Direct sums contain no dyadic interval decomposition or coefficient DAG.
fn direct(p: &Prepared, rho: V, point: &[V]) -> Vec<V> {
    let mut common = ZERO;
    let mut operators = vec![ZERO; p.active.len()];
    let mut power = ONE;
    for j in 0..p.n {
        let pair = f::eadd(equality(j + 2, point),
                          f::escale(equality(j, point), p.b[j]));
        common = f::eadd(common, f::emul(power, pair));
        let k = p.schedule[j];
        operators[k] = f::eadd(operators[k], f::emul(power, equality(j + 1, point)));
        power = f::emul(power, rho);
    }
    std::iter::once(common).chain(operators).collect()
}

fn circuit<C: CircuitContext>(c: &mut C, p: &Prepared, wires: &[W]) -> Vec<W> {
    let values: Vec<f::E> = wires.chunks_exact(192).map(f::ext_from_bits).collect();
    let (common, operators) = crate::weighted_temporal::residual_sums(c, p, values[0], &values[1..]);
    std::iter::once(common).chain(operators).flat_map(|value| f::ext_le_bits(&value)).collect()
}

fn check_temporal(p: &Prepared) {
    assert_eq!(p.n, 65);
    let ell = (p.size / p.d).ilog2() as usize;
    let point: Vec<V> = (0..ell as u64)
        .map(|i| [f::P - 27 - i, f::P - 61 - 2 * i, f::P - 103 - 3 * i]).collect();
    let mut public_counts = None;
    for rho in [ZERO, ONE, [2, 3, 5]] {
        let bytes: Vec<u8> = std::iter::once(rho).chain(point.iter().copied())
            .flat_map(model::extension_bytes).collect();
        let expected: Vec<u8> = direct(p, rho, &point).into_iter()
            .flat_map(model::extension_bytes).collect();
        let mut counter = harness::Counter::new();
        let wires = counter.inputs(bytes.len() * 8);
        let _ = circuit(&mut counter, p, &wires);
        let counts = counter.counts();
        if let Some(previous) = public_counts {
            assert_eq!(counts, previous, "public circuit counts changed with rho");
        }
        public_counts = Some(counts);
        let (output, executed) = harness::execute(harness::bits_le(&bytes), |c, w| circuit(c, p, w));
        assert_eq!(executed, counts, "counter and full temporal execution disagree");
        assert_eq!(harness::bytes_le(&output), expected, "temporal result differs from direct oracle");
    }
}

#[test]
fn hf08_period21_irregular_coefficients_share_correct_temporal_wires() {
    let schedule = (0..65).map(|j| 1 + 3 * (((j * j + 3 * j + j / 3) % 7) % 2)).collect();
    let p = prepared(schedule);
    assert_eq!(p.active, vec![1, 4]);
    assert_eq!(crate::temporal::minimum_period(&p.schedule), Some(21));
    check_temporal(&p);
}

#[test]
fn hf08_late_schedule_failure_executes_linear_operators_with_weighted_coefficients() {
    let mut schedule = vec![1; 65];
    schedule[64] = 4;
    let p = prepared(schedule);
    assert_eq!(p.active, vec![1, 4]);
    assert!(crate::temporal::minimum_period(&p.schedule).is_none());
    check_temporal(&p);
}
