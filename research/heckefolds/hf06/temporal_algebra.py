"""Independent division-free temporal sums for the HF06 algebra audit.

Field operations come from the frozen arbitrary-integer HF04 oracle. Interval
prefixes and suffix residue tables use different schedules from its dense MLE.
Every branch and cache key below depends on public bounds or coefficients.
"""

from research.heckefolds.hf04 import reference as f


PERIOD_CAP = 32
PERIOD_POLICY = "smallest_verified_finite_prefix_period"


def _bounds(bits, lower, upper):
    if type(bits) is not int or not 0 <= bits <= 13:
        raise ValueError("time cube requires 0..13 bits")
    if (type(lower) is not int or type(upper) is not int
            or not 0 <= lower <= upper <= 1 << bits):
        raise ValueError("interval must lie inside the time cube")


def detect_period(values, cap=PERIOD_CAP):
    """Return the smallest verified period of this finite public sequence.

    A short sequence always admits its own length as a period. Eligibility says
    nothing about an extension beyond the supplied sequence.
    """
    if type(cap) is not int or not 1 <= cap <= PERIOD_CAP:
        raise ValueError("period cap must be an integer in 1..32")
    values = tuple(values)
    if not 1 <= len(values) <= 4096:
        raise ValueError("public sequence length must be in 1..4096")
    for value in values:
        f.canonical(value)
    for period in range(1, min(cap, len(values)) + 1):
        if all(value == values[index % period] for index, value in enumerate(values)):
            return period
    return None


def period_profile(schedule, b):
    if len(schedule) != len(b):
        raise ValueError("schedule and recurrence coefficient lengths differ")
    schedule_period = detect_period(schedule)
    b_period = detect_period(b)
    eligible = schedule_period is not None and b_period is not None
    return {"period_cap": PERIOD_CAP, "schedule_period": schedule_period,
            "b_period": b_period, "eligible": eligible,
            "periodic_fallback_as": None if eligible else "compact_interval_sparse",
            "period_policy": PERIOD_POLICY}


def interval_shape(bits, lower, upper):
    """Aligned, left-to-right dyadic cover using only public integers."""
    _bounds(bits, lower, upper)
    blocks = []

    def visit(first, remaining):
        stop = first + (1 << remaining)
        if stop <= lower or upper <= first:
            return
        if lower <= first and stop <= upper:
            blocks.append((first, remaining))
            return
        half = 1 << (remaining - 1)
        visit(first, remaining - 1)
        visit(first + half, remaining - 1)

    if lower < upper:
        visit(0, bits)
    return tuple(blocks)


class TemporalContext:
    """Share powers, suffix tables, and interval prefixes for one dynamic input."""

    def __init__(self, point, rho):
        self.point = tuple(f.ext(value) for value in point)
        self.bits = len(self.point)
        _bounds(self.bits, 0, 1 << self.bits)
        self.rho = f.ext(rho)
        self.complements = tuple(f.sub(f.ONE, value) for value in self.point)
        powers = []
        power = self.rho
        for index in range(self.bits):
            powers.append(power)
            if index + 1 < self.bits:
                power = f.mul(power, power)
        self.powers = tuple(powers)
        self._prefix_cache = {}
        self._residue_cache = {}
        self._geometric_suffixes = None
        self._geometric_intervals = {}

    def prefix_blocks(self, lower, upper):
        """Attach a shared-prefix equality weight to every interval block."""
        _bounds(self.bits, lower, upper)
        key = (lower, upper)
        if key in self._prefix_cache:
            return self._prefix_cache[key]
        blocks = []

        def visit(first, remaining, weight):
            stop = first + (1 << remaining)
            if stop <= lower or upper <= first:
                return
            if lower <= first and stop <= upper:
                blocks.append((first, remaining, weight))
                return
            depth = self.bits - remaining
            middle = first + (1 << (remaining - 1))
            if lower < middle and first < upper:
                visit(first, remaining - 1, f.mul(weight, self.complements[depth]))
            if lower < stop and middle < upper:
                visit(middle, remaining - 1, f.mul(weight, self.point[depth]))

        if lower < upper:
            visit(0, self.bits, f.ONE)
        result = tuple(blocks)
        assert tuple((a, s) for a, s, _ in result) == interval_shape(self.bits, lower, upper)
        self._prefix_cache[key] = result
        return result

    def geometric_suffixes(self):
        """G_s = sum_{u<2^s} rho^u chi_u(last s coordinates)."""
        if self._geometric_suffixes is None:
            values = [f.ONE]
            for size in range(self.bits):
                depth = self.bits - 1 - size
                factor = f.add(self.complements[depth], f.mul(self.point[depth], self.powers[size]))
                values.append(f.mul(values[-1], factor))
            self._geometric_suffixes = tuple(values)
        return self._geometric_suffixes

    def residue_suffixes(self, period):
        """D_s[r] = sum_{u<2^s, u mod q=r} rho^u chi_u(suffix)."""
        if type(period) is not int or not 1 <= period <= PERIOD_CAP:
            raise ValueError("residue period must be an integer in 1..32")
        if period in self._residue_cache:
            return self._residue_cache[period]
        current = [f.ONE] + [f.ZERO] * (period - 1)
        tables = [tuple(current)]
        for size in range(self.bits):
            depth = self.bits - 1 - size
            zero_factor = self.complements[depth]
            one_factor = f.mul(self.point[depth], self.powers[size])
            advance = (1 << size) % period
            following = [f.add(f.mul(zero_factor, current[residue]),
                               f.mul(one_factor, current[(residue - advance) % period]))
                         for residue in range(period)]
            current = following
            tables.append(tuple(current))
        result = tuple(tables)
        self._residue_cache[period] = result
        return result

    def geometric_interval(self, lower, upper):
        """F_[L,U) = sum_{L<=t<U} rho^(t-L) chi_t(point)."""
        _bounds(self.bits, lower, upper)
        key = (lower, upper)
        if key in self._geometric_intervals:
            return self._geometric_intervals[key]
        blocks = self.prefix_blocks(lower, upper)
        suffix = self.geometric_suffixes()
        result, anchored_power = f.ZERO, f.ONE
        for index, (_, size, prefix) in enumerate(blocks):
            term = f.mul(f.mul(anchored_power, prefix), suffix[size])
            result = f.add(result, term)
            if index + 1 < len(blocks):
                anchored_power = f.mul(anchored_power, self.powers[size])
        self._geometric_intervals[key] = result
        return result

    def periodic_interval(self, lower, upper, coefficients, phase=0):
        """Sum rho^(t-L) c[(t-L+phase) mod q] chi_t over [L,U)."""
        _bounds(self.bits, lower, upper)
        coefficients = tuple(coefficients)
        if not 1 <= len(coefficients) <= PERIOD_CAP or type(phase) is not int:
            raise ValueError("coefficient period requires 1..32 entries and an integer phase")
        for value in coefficients:
            f.canonical(value)
        period = len(coefficients)
        tables = self.residue_suffixes(period)
        blocks = self.prefix_blocks(lower, upper)
        result, anchored_power = f.ZERO, f.ONE
        for index, (first, size, prefix) in enumerate(blocks):
            shifted = (first - lower + phase) % period
            masked = f.total(f.scale(value, coefficients[(shifted + residue) % period])
                             for residue, value in enumerate(tables[size]))
            term = f.mul(f.mul(anchored_power, prefix), masked)
            result = f.add(result, term)
            if index + 1 < len(blocks):
                anchored_power = f.mul(anchored_power, self.powers[size])
        return result


def geometric_interval(point, rho, lower, upper):
    return TemporalContext(point, rho).geometric_interval(lower, upper)


def periodic_interval(point, rho, lower, upper, coefficients, phase=0):
    return TemporalContext(point, rho).periodic_interval(lower, upper, coefficients, phase)


def _linear_temporal(data, time):
    """Reverse Horner oracle for the unaccelerated C and b contributions."""
    previous, by_operator = f.ZERO, [f.ZERO] * len(data["adjoints"])
    for index in reversed(range(data["n"])):
        previous = f.add(f.mul(data["rho"], previous),
                         f.scale(f.equality_at(index, time), data["b"][index]))
        by_operator = [f.mul(data["rho"], value) for value in by_operator]
        operator = data["schedule"][index]
        by_operator[operator] = f.add(by_operator[operator], f.equality_at(index + 1, time))
    return previous, by_operator


def temporal_sums(data, method="periodic"):
    """Return P and C_k, matching whole-arm periodic eligibility/fallback."""
    if method not in ("interval", "periodic"):
        raise ValueError("unknown temporal arithmetic method")
    time = data["point"][:data["T"].bit_length() - 1]
    context = TemporalContext(time, data["rho"])
    successor = context.geometric_interval(2, data["n"] + 2)
    profile = period_profile(data["schedule"], data["b"])
    if method == "interval" or not profile["eligible"]:
        previous, by_operator = _linear_temporal(data, time)
    else:
        schedule_period = profile["schedule_period"]
        b_period = profile["b_period"]
        previous = f.ZERO if all(value == 0 for value in data["b"]) else context.periodic_interval(
            0, data["n"], data["b"][:b_period])
        by_operator = []
        for operator in range(len(data["adjoints"]) - 1):
            mask = tuple(int(index == operator) for index in data["schedule"][:schedule_period])
            by_operator.append(context.periodic_interval(1, data["n"] + 1, mask))
        total = context.geometric_interval(1, data["n"] + 1)
        by_operator.append(f.sub(total, f.total(by_operator)))
    return f.add(successor, previous), tuple(by_operator)


def residual_mle(data, method="periodic"):
    common, by_operator = temporal_sums(data, method)
    coordinate = data["point"][data["T"].bit_length() - 1:]
    positive = f.mul(common, f.mle(data["projection"], coordinate))
    negative = f.total(f.mul(weight, f.mle(adjoint, coordinate))
                       for weight, adjoint in zip(by_operator, data["adjoints"]))
    return f.sub(positive, negative)
