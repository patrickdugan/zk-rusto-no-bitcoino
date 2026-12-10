"""HF-01 exact finite-field recurrence checks and adversarial fixtures.

These routines inspect the whole witness. They implement algebraic batching,
not a polynomial commitment, hiding scheme, or argument of knowledge.
"""

from dataclasses import dataclass
from math import isqrt


def require_integer(value, name):
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact integer")


def is_prime(value):
    require_integer(value, "field")
    return value >= 2 and all(value % d for d in range(2, isqrt(value) + 1))


@dataclass(frozen=True)
class Recurrence:
    matrix: tuple
    b: int
    field: int

    def __post_init__(self):
        require_integer(self.b, "b")
        if not is_prime(self.field):
            raise ValueError("The experiment requires a prime field")
        size = len(self.matrix)
        if size == 0 or any(len(row) != size for row in self.matrix):
            raise ValueError("A must be a nonempty square matrix")
        for row in self.matrix:
            for value in row:
                require_integer(value, "matrix entry")
        object.__setattr__(self, "matrix", tuple(
            tuple(x % self.field for x in row) for row in self.matrix))
        object.__setattr__(self, "b", self.b % self.field)

    @property
    def dimension(self):
        return len(self.matrix)

    def vector(self, value):
        if len(value) != self.dimension:
            raise ValueError("Vector dimension does not match A")
        for coordinate in value:
            require_integer(coordinate, "vector coordinate")
        return tuple(x % self.field for x in value)

    def action(self, value):
        value = self.vector(value)
        return tuple(sum(a * x for a, x in zip(row, value)) % self.field
                     for row in self.matrix)

    def trace_from_errors(self, initial0, initial1, errors):
        """Realize arbitrary errors with fixed initial conditions."""
        if not errors:
            raise ValueError("At least one transition is required")
        trace = [self.vector(initial0), self.vector(initial1)]
        for error in errors:
            error = self.vector(error)
            av = self.action(trace[-1])
            trace.append(tuple((a - self.b * old + e) % self.field
                               for a, old, e in zip(av, trace[-2], error)))
        return tuple(trace)

    def trace(self, initial0, initial1, steps):
        require_integer(steps, "steps")
        if steps < 1:
            raise ValueError("At least one transition is required")
        return self.trace_from_errors(initial0, initial1,
                                      [(0,) * self.dimension] * steps)

    def validate_trace(self, trace):
        if len(trace) < 3:
            raise ValueError("A trace needs two initial states and a transition")
        return tuple(self.vector(v) for v in trace)

    def errors(self, trace):
        trace = self.validate_trace(trace)
        return tuple(tuple((new - a + self.b * old) % self.field
                           for new, a, old in zip(trace[r + 1],
                                                  self.action(trace[r]),
                                                  trace[r - 1]))
                     for r in range(1, len(trace) - 1))

    def weighted(self, vectors, challenge):
        """Horner evaluation in ascending coefficient order."""
        require_integer(challenge, "challenge")
        result = [0] * self.dimension
        for vector in reversed(vectors):
            vector = self.vector(vector)
            result = [(challenge * a + b) % self.field
                      for a, b in zip(result, vector)]
        return tuple(result)

    def residual(self, trace, challenge):
        return self.weighted(self.errors(trace), challenge)

    def batched_residual(self, trace, challenge):
        """Three weighted sums and one application of A, valid even at zero."""
        trace = self.validate_trace(trace)
        future = self.weighted(trace[2:], challenge)
        middle = self.weighted(trace[1:-1], challenge)
        past = self.weighted(trace[:-2], challenge)
        return tuple((f - a + self.b * p) % self.field
                     for f, a, p in zip(future, self.action(middle), past))

    def endpoint_lhs(self, trace, challenge):
        """Return rho*R(rho) using S(rho) and four boundary states.

        At rho=0 this expression is zero for every trace. Callers must either
        choose rho in F^* or separately check e_1 at zero.
        """
        require_integer(challenge, "challenge")
        trace = self.validate_trace(trace)
        n = len(trace) - 2
        q = self.field
        rho = challenge % q
        middle = self.weighted(trace[1:-1], rho)
        amiddle = self.action(middle)
        return tuple(((1 + self.b * rho * rho) * s - rho * a - v1
                      + pow(rho, n, q) * last + self.b * rho * v0
                      - self.b * pow(rho, n + 1, q) * vn) % q
                     for s, a, v0, v1, vn, last in
                     zip(middle, amiddle, trace[0], trace[1],
                         trace[-2], trace[-1]))

    def fold(self, left, right, challenge):
        require_integer(challenge, "challenge")
        left = self.validate_trace(left)
        right = self.validate_trace(right)
        if len(left) != len(right):
            raise ValueError("Folded traces must have the same length")
        return tuple(tuple((x + challenge * y) % self.field
                           for x, y in zip(u, v)) for u, v in zip(left, right))


def polynomial_with_roots(roots, field):
    if not is_prime(field):
        raise ValueError("The experiment requires a prime field")
    coefficients = [1]
    for root in roots:
        require_integer(root, "root")
        product = [0] * (len(coefficients) + 1)
        for i, coefficient in enumerate(coefficients):
            product[i] = (product[i] - root * coefficient) % field
            product[i + 1] = (product[i + 1] + coefficient) % field
        coefficients = product
    return coefficients


def accepting_challenges(instance, trace):
    errors = instance.errors(trace)
    zero = (0,) * instance.dimension
    return [r for r in range(instance.field)
            if instance.weighted(errors, r) == zero]


def fast_terminal(instance, initial0, initial1, steps):
    """Public terminal-state baseline using binary transfer-matrix powering.

    Returns v_(steps+1) and the exact number of dense matrix products.
    This computes an endpoint; it does not authenticate a submitted trace.
    """
    require_integer(steps, "steps")
    if steps < 1:
        raise ValueError("At least one transition is required")
    d, q = instance.dimension, instance.field
    v0, v1 = instance.vector(initial0), instance.vector(initial1)
    size = 2 * d
    matrix = tuple(tuple(
        instance.matrix[i][j] if i < d and j < d else
        (-instance.b if i == j - d else 0) % q if i < d else
        int(i - d == j) if j < d else 0
        for j in range(size)) for i in range(size))
    accumulator = tuple(tuple(int(i == j) for j in range(size)) for i in range(size))

    def multiply(left, right):
        return tuple(tuple(sum(left[i][k] * right[k][j] for k in range(size)) % q
                           for j in range(size)) for i in range(size))

    products = 0
    exponent = steps
    while exponent:
        if exponent & 1:
            accumulator = multiply(accumulator, matrix)
            products += 1
        exponent >>= 1
        if exponent:
            matrix = multiply(matrix, matrix)
            products += 1
    start = v1 + v0
    terminal = tuple(sum(accumulator[i][j] * start[j] for j in range(size)) % q
                     for i in range(d))
    return terminal, products
