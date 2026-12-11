"""Independent exact weighted coefficient fold over the cubic Goldilocks field."""

from functools import lru_cache

from research.heckefolds.hf04 import reference as f
from research.heckefolds.hf06 import temporal_algebra as temporal
from research.heckefolds.hf07 import mixed_algebra as mixed


ARITHMETIC_VERSION = "weighted-coefficient-dag-v1"
FACTOR_POLICY = "verified-operator-weighted-b-v1"
ARM = "compact_weighted_b_sparse"


def weighted_fold(coefficients, rho, point, *, memoize=True):
    coefficients = tuple(f.canonical(x) for x in coefficients)
    rho, point = f.ext(rho), tuple(map(f.ext, point))
    if not 1 <= len(point) <= 13 or not 1 <= len(coefficients) <= 1 << len(point):
        raise ValueError("coefficient vector and bounded time cube disagree")
    values = coefficients + (0,) * ((1 << len(point)) - len(coefficients))
    powers = [rho]
    for _ in range(1, len(point)):
        powers.append(f.mul(powers[-1], powers[-1]))
    high = [f.mul(z, powers[len(point)-1-i]) for i, z in enumerate(point)]
    low = [f.sub(f.ONE, z) for z in point]

    def fold(vector):
        if not any(vector):
            return f.ZERO
        if len(vector) == 1:
            return (vector[0], 0, 0)
        half = len(vector) // 2
        bit = len(point) - (len(vector).bit_length()-1)
        left, right = visit(vector[:half]), visit(vector[half:])
        return f.add(f.mul(low[bit], left), f.mul(high[bit], right))

    visit = lru_cache(maxsize=None)(fold) if memoize else fold
    return visit(values)


def specialization(statement):
    b = tuple(map(int, statement["b"]))
    q = temporal.detect_period(statement["schedule"])
    zero = not any(b)
    return {"policy": FACTOR_POLICY, "arithmetic_version": ARITHMETIC_VERSION,
            "schedule_period": q, "period_cap": temporal.PERIOD_CAP,
            "operator_method": "periodic" if q else "linear",
            "b_method": "zero" if zero else "weighted_public_subvector_dag",
            "delegated_to": ("compact_periodic_sparse" if q else "compact_interval_sparse") if zero else None,
            "coefficient_cube_words": 1 << (len(b)+1).bit_length(),
            "memoization_key": "complete_public_subvector_including_length"}


def residual_mle(data):
    bits = data["T"].bit_length()-1
    time, coordinate = data["point"][:bits], data["point"][bits:]
    context = temporal.TemporalContext(time, data["rho"])
    q = temporal.detect_period(data["schedule"])
    operators = (mixed._periodic_operators(data, context, q) if q
                 else mixed._linear_operators(data, time))
    successor = context.geometric_interval(2, data["n"]+2)
    previous = weighted_fold(data["b"], data["rho"], time)
    positive = f.mul(f.add(successor, previous), f.mle(data["projection"], coordinate))
    negative = f.total(f.mul(weight, f.mle(adjoint, coordinate))
                       for weight, adjoint in zip(operators, data["adjoints"]))
    return f.sub(positive, negative)
