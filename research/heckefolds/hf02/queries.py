"""Exact adjoint compilation for public varying-operator trace constraints.

This reference inspects the full trace. The Rust adapter authenticates the same
two linear claims using upstream WHIR and independently drawn extension elements.
"""

from dataclasses import dataclass

from research.heckefolds.hf02.algebra import _integer, _matrix, _prime_field


@dataclass(frozen=True)
class Problem:
    operators: tuple
    schedule: tuple
    b: tuple
    field: int

    def __post_init__(self):
        _prime_field(self.field)
        if not self.operators or len(self.operators) > 64:
            raise ValueError("operator count must be 1..64")
        d = _matrix(self.operators[0])
        if d > 64 or any(_matrix(a) != d for a in self.operators):
            raise ValueError("operators must share a dimension in 1..64")
        if not 1 <= len(self.schedule) <= 4096 or len(self.schedule) != len(self.b):
            raise ValueError("schedule and b must have the same length in 1..4096")
        for index in self.schedule:
            _integer(index, "schedule index", 0)
            if index >= len(self.operators):
                raise ValueError("operator index out of range")
        for value in self.b:
            _integer(value, "b")
        object.__setattr__(self, "operators", tuple(tuple(tuple(x % self.field for x in row)
                                                         for row in a) for a in self.operators))
        object.__setattr__(self, "schedule", tuple(self.schedule))
        object.__setattr__(self, "b", tuple(x % self.field for x in self.b))

    @property
    def d(self):
        return len(self.operators[0])

    @property
    def n(self):
        return len(self.schedule)

    def vector(self, vector):
        if len(vector) != self.d:
            raise ValueError("vector dimension mismatch")
        for value in vector:
            _integer(value, "vector coordinate")
        return tuple(x % self.field for x in vector)

    def action(self, index, vector):
        _integer(index, "operator index", 0)
        if index >= len(self.operators):
            raise ValueError("operator index out of range")
        vector = self.vector(vector)
        return tuple(sum(x * y for x, y in zip(row, vector)) % self.field
                     for row in self.operators[index])

    def trace(self, initial0, initial1, errors=None):
        if errors is None:
            errors = [(0,) * self.d] * self.n
        if len(errors) != self.n:
            raise ValueError("one error vector is required per transition")
        result = [self.vector(initial0), self.vector(initial1)]
        for index, b, error in zip(self.schedule, self.b, errors):
            av = self.action(index, result[-1])
            error = self.vector(error)
            result.append(tuple((a - b * old + e) % self.field
                                for a, old, e in zip(av, result[-2], error)))
        return tuple(result)

    def validate_trace(self, trace):
        if len(trace) != self.n + 2:
            raise ValueError("trace length does not match schedule")
        return tuple(self.vector(v) for v in trace)

    def errors(self, trace):
        trace = self.validate_trace(trace)
        return tuple(tuple((new - a + b * old) % self.field
                           for new, a, old in zip(trace[r + 1], self.action(index, trace[r]),
                                                  trace[r - 1]))
                     for r, (index, b) in enumerate(zip(self.schedule, self.b), 1))

    def residual_projection(self, trace, rho, projection):
        _integer(rho, "rho")
        projection = self.vector(projection)
        return sum(pow(rho, r, self.field) * sum(a * e for a, e in zip(projection, error))
                   for r, error in enumerate(self.errors(trace))) % self.field

    def adjoints(self, projection):
        projection = self.vector(projection)
        return {index: tuple(sum(self.operators[index][j][i] * projection[j]
                                 for j in range(self.d)) % self.field for i in range(self.d))
                for index in sorted(set(self.schedule))}

    def weights(self, rho, projection):
        """Return one residual covector, caching each public operator's adjoint."""
        _integer(rho, "rho")
        projection = self.vector(projection)
        adjoints = self.adjoints(projection)
        weights = [0] * ((self.n + 2) * self.d)
        power = 1
        for r, (index, b) in enumerate(zip(self.schedule, self.b), 1):
            for j, a in enumerate(projection):
                weights[(r + 1) * self.d + j] += power * a
                weights[r * self.d + j] -= power * adjoints[index][j]
                weights[(r - 1) * self.d + j] += power * b * a
            power = power * rho % self.field
        return tuple(x % self.field for x in weights)

    def endpoint_weights(self, randomness, initial0, initial1, terminal):
        if len(randomness) != 3 * self.d:
            raise ValueError("three independently sampled boundary vectors are required")
        for value in randomness:
            _integer(value, "boundary challenge")
        expected_vectors = [self.vector(v) for v in (initial0, initial1, terminal)]
        weights = [0] * ((self.n + 2) * self.d)
        expected = 0
        for block, row_index in enumerate((0, 1, self.n + 1)):
            for j in range(self.d):
                coefficient = randomness[block * self.d + j] % self.field
                weights[row_index * self.d + j] += coefficient
                expected += coefficient * expected_vectors[block][j]
        return tuple(x % self.field for x in weights), expected % self.field

    def dot(self, weights, trace):
        trace = self.validate_trace(trace)
        if len(weights) != (self.n + 2) * self.d:
            raise ValueError("covector length mismatch")
        for value in weights:
            _integer(value, "covector coordinate")
        return sum(a * b for a, b in zip(weights, (x for row in trace for x in row))) % self.field


def projection_reuse_fixture(field=17):
    if field != 17:
        raise ValueError("this persisted fixture uses the actual weight-24 matrices modulo 17")
    problem = Problem((((16, 1), (12, 10)), ((4, 3), (2, 3))), (0, 1), (0, 0), field)
    trace = ((0, 0), (0, 0), (0, 1), (2, 3))
    assert problem.errors(trace) == ((0, 1), (16, 0))
    reused = sum(problem.dot(problem.weights(rho, (1, rho)), trace) == 0 for rho in range(field))
    independent_eta = sum(problem.dot(problem.weights(rho, (1, eta)), trace) == 0
                          for rho in range(field) for eta in range(field))
    full_uniform = sum(problem.residual_projection(trace, rho, (a, b)) == 0
                       for rho in range(field) for a in range(field) for b in range(field))
    return {
        "field": field, "trace": trace, "errors": problem.errors(trace),
        "public_boundary_values": [trace[0], trace[1], trace[-1]],
        "same_rho_projection": {"accepted": reused, "cases": field},
        "independent_eta_projection": {"accepted": independent_eta, "cases": field ** 2},
        "full_uniform_projection": {"accepted": full_uniform, "cases": field ** 3},
    }
