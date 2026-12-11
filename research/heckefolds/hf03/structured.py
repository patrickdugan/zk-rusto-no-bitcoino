"""Independent exact reference for time/coordinate WHIR linear forms.

Flattening is time-major: index = time * dimension + coordinate. WHIR orders
MLE point coordinates from the most significant index bit to the least, so
power-of-two state dimensions split the point into time and coordinate parts.
The operation counters describe this Python reference, not Rust instructions.
"""

from dataclasses import dataclass

from research.heckefolds.hf02.algebra import _integer
from research.heckefolds.hf02.queries import Problem


@dataclass
class FieldOps:
    field: int
    additions: int = 0
    multiplications: int = 0

    def add(self, left, right):
        self.additions += 1
        return (left + right) % self.field

    def sub(self, left, right):
        self.additions += 1
        return (left - right) % self.field

    def mul(self, left, right):
        self.multiplications += 1
        return left * right % self.field

    def counts(self):
        return {"additions": self.additions, "multiplications": self.multiplications}


def _point(point, bits, field):
    if len(point) != bits:
        raise ValueError("MLE point length must match the padded Boolean cube")
    for coordinate in point:
        _integer(coordinate, "MLE coordinate")
    return tuple(x % field for x in point)


def equality_weights(point, ops):
    """All Boolean equality weights, in MSB-first index order, without inverses."""
    weights = [1]
    for z in point:
        complement = ops.sub(1, z)
        weights = [value for old in weights
                   for value in (ops.mul(old, complement), ops.mul(old, z))]
    return weights


def equality_at(index, point, ops):
    if not 0 <= index < 1 << len(point):
        raise ValueError("Boolean index outside point domain")
    value = 1
    for bit, z in zip(range(len(point) - 1, -1, -1), point):
        value = ops.mul(value, z if (index >> bit) & 1 else ops.sub(1, z))
    return value


def dense_mle(values, point, field, ops=None):
    """Fold adjacent coefficients, starting with the least significant bit."""
    if not values or len(values) & (len(values) - 1):
        raise ValueError("dense MLE requires a nonempty power-of-two vector")
    point = _point(point, len(values).bit_length() - 1, field)
    ops = ops or FieldOps(field)
    if ops.field != field:
        raise ValueError("counter field mismatch")
    work = list(values)
    for z in reversed(point):
        work = [ops.add(left, ops.mul(z, ops.sub(right, left)))
                for left, right in zip(work[::2], work[1::2])]
    return work[0] % field


@dataclass(frozen=True)
class StructuredQueries:
    problem: Problem
    rho: int
    projection: tuple
    boundary: tuple
    adjoints: tuple

    @classmethod
    def compile(cls, problem, rho, projection, boundary):
        if problem.d & (problem.d - 1):
            raise ValueError("structured layout requires a power-of-two state dimension")
        _integer(rho, "temporal challenge")
        projection = problem.vector(projection)
        if len(boundary) != 3 * problem.d:
            raise ValueError("three boundary vectors are required")
        for value in boundary:
            _integer(value, "boundary challenge")
        return cls(problem, rho % problem.field, projection,
                   tuple(x % problem.field for x in boundary),
                   tuple(sorted(problem.adjoints(projection).items())))

    @property
    def time_words(self):
        return 1 << (self.problem.n + 1).bit_length()

    @property
    def padded_words(self):
        return self.time_words * self.problem.d

    def split(self, point):
        point = _point(point, self.padded_words.bit_length() - 1, self.problem.field)
        time_bits = self.time_words.bit_length() - 1
        return point[:time_bits], point[time_bits:]

    def dense_forms(self):
        p = self.problem
        residual = p.weights(self.rho, self.projection)
        boundary, _ = p.endpoint_weights(self.boundary, (0,) * p.d, (0,) * p.d, (0,) * p.d)
        padding = (0,) * (self.padded_words - len(residual))
        return residual + padding, boundary + padding

    def residual_mle(self, point, ops=None):
        p = self.problem
        ops = ops or FieldOps(p.field)
        if ops.field != p.field:
            raise ValueError("counter field mismatch")
        time_point, coordinate_point = self.split(point)
        time_weights = equality_weights(time_point, ops)
        alpha = dense_mle(self.projection, coordinate_point, p.field, ops)
        operator_values = {k: dense_mle(vector, coordinate_point, p.field, ops)
                           for k, vector in self.adjoints}
        temporal = {k: 0 for k, _ in self.adjoints}
        shifted, power = 0, 1
        for r, (index, b) in enumerate(zip(p.schedule, p.b)):
            shifted = ops.add(shifted, ops.mul(power, time_weights[r + 2]))
            if b:
                shifted = ops.add(shifted, ops.mul(ops.mul(power, b), time_weights[r]))
            temporal[index] = ops.add(temporal[index], ops.mul(power, time_weights[r + 1]))
            power = ops.mul(power, self.rho)
        result = ops.mul(shifted, alpha)
        for index, value in temporal.items():
            result = ops.sub(result, ops.mul(value, operator_values[index]))
        return result

    def boundary_mle(self, point, ops=None):
        p = self.problem
        ops = ops or FieldOps(p.field)
        if ops.field != p.field:
            raise ValueError("counter field mismatch")
        time_point, coordinate_point = self.split(point)
        result = 0
        for block, row in enumerate((0, 1, p.n + 1)):
            value = dense_mle(self.boundary[block * p.d:(block + 1) * p.d],
                              coordinate_point, p.field, ops)
            result = ops.add(result, ops.mul(equality_at(row, time_point, ops), value))
        return result

    def storage_ledger(self):
        p = self.problem
        k = len(self.adjoints)
        return {
            "state_dimension": p.d, "transitions": p.n,
            "padded_time_words": self.time_words, "padded_witness_words": self.padded_words,
            "scheduled_operators": k,
            "dense_form_extension_elements": 2 * self.padded_words,
            "structured_challenge_and_adjoint_extension_elements": 1 + (k + 4) * p.d,
            "structured_residual_time_scratch_elements": self.time_words,
            "shared_public_schedule_entries": p.n,
            "shared_public_b_entries": p.n,
            "shared_public_operator_base_elements": len(p.operators) * p.d * p.d,
            "scope": "logical element counts; allocator overhead and upstream prover buffers excluded",
        }
