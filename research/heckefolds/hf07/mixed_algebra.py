"""Independent factor-wise temporal algebra for HF-07.

The frozen HF-06 interval engine supplies anchored polynomial sums. Linear
factors use direct powers and equality polynomials, independently of the
native circuit's shared basis traversal. Field arithmetic and dense checks
come from the frozen arbitrary-integer HF-04 oracle.
"""

from research.heckefolds.hf04 import reference as f
from research.heckefolds.hf06 import temporal_algebra as frozen


PERIOD_CAP = frozen.PERIOD_CAP
FACTOR_POLICY = "independent_verified_periods-v1"
OPERATOR_ARM = "compact_periodic_operator_sparse"
B_ARM = "compact_periodic_b_sparse"
METHOD_ARMS = {"periodic_operator": OPERATOR_ARM, "periodic_b": B_ARM}


def factor_profile(schedule, b):
    """Describe each mixed candidate using only complete public sequences.

    Relabeling active operator indices injectively preserves every equality
    used by period detection. The profile therefore agrees before and after
    the frozen parser's active-index remapping.
    """
    schedule, b = tuple(schedule), tuple(b)
    periods = frozen.period_profile(schedule, b)
    schedule_period, b_period = periods["schedule_period"], periods["b_period"]
    b_all_zero = all(value == 0 for value in b)
    if schedule_period is None:
        operator = {"operator_method": "linear", "b_method": "zero" if b_all_zero else "linear",
                    "delegated_to": "compact_interval_sparse"}
    elif b_all_zero:
        operator = {"operator_method": "periodic", "b_method": "zero",
                    "delegated_to": "compact_periodic_sparse"}
    else:
        operator = {"operator_method": "periodic", "b_method": "linear", "delegated_to": None}
    if b_period is None or b_all_zero:
        coefficient = {"operator_method": "linear", "b_method": "zero" if b_all_zero else "linear",
                       "delegated_to": "compact_interval_sparse"}
    else:
        coefficient = {"operator_method": "linear", "b_method": "periodic", "delegated_to": None}
    return {"policy": FACTOR_POLICY, "period_cap": PERIOD_CAP,
            "schedule_period": schedule_period, "b_period": b_period, "b_all_zero": b_all_zero,
            "candidates": {OPERATOR_ARM: operator, B_ARM: coefficient}}


def _linear_b(data, time):
    """Direct sum of rho^j b_j chi_j, without a period assumption."""
    result, power = f.ZERO, f.ONE
    for index, scalar in enumerate(data["b"]):
        term = f.scale(f.mul(power, f.equality_at(index, time)), scalar)
        result = f.add(result, term)
        power = f.mul(power, data["rho"])
    return result


def _linear_operators(data, time):
    """Direct sums of rho^j [s_j=k] chi_(j+1) for arbitrary schedules."""
    result, power = [f.ZERO] * len(data["adjoints"]), f.ONE
    for index, operator in enumerate(data["schedule"]):
        term = f.mul(power, f.equality_at(index + 1, time))
        result[operator] = f.add(result[operator], term)
        power = f.mul(power, data["rho"])
    return tuple(result)


def _periodic_operators(data, context, period):
    by_operator = []
    for operator in range(len(data["adjoints"]) - 1):
        coefficients = tuple(int(index == operator) for index in data["schedule"][:period])
        by_operator.append(context.periodic_interval(1, data["n"] + 1, coefficients))
    complete = context.geometric_interval(1, data["n"] + 1)
    by_operator.append(f.sub(complete, f.total(by_operator)))
    return tuple(by_operator)


def temporal_sums(data, method="periodic_operator"):
    """Return P and C_k for one independently specialized candidate."""
    if not isinstance(method, str) or method not in METHOD_ARMS:
        raise ValueError("unknown factor arithmetic method")
    profile = factor_profile(data["schedule"], data["b"])
    candidate = profile["candidates"][METHOD_ARMS[method]]
    delegated = candidate["delegated_to"]
    if delegated is not None:
        return frozen.temporal_sums(data, "periodic" if delegated == "compact_periodic_sparse" else "interval")
    time = data["point"][:data["T"].bit_length() - 1]
    context = frozen.TemporalContext(time, data["rho"])
    successor = context.geometric_interval(2, data["n"] + 2)
    if method == "periodic_operator":
        by_operator = _periodic_operators(data, context, profile["schedule_period"])
        previous = _linear_b(data, time)
    else:
        by_operator = _linear_operators(data, time)
        previous = context.periodic_interval(0, data["n"], data["b"][:profile["b_period"]])
    return f.add(successor, previous), by_operator


def residual_mle(data, method="periodic_operator"):
    common, by_operator = temporal_sums(data, method)
    coordinate = data["point"][data["T"].bit_length() - 1:]
    positive = f.mul(common, f.mle(data["projection"], coordinate))
    negative = f.total(f.mul(weight, f.mle(adjoint, coordinate))
                       for weight, adjoint in zip(by_operator, data["adjoints"]))
    return f.sub(positive, negative)
