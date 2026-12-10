"""Exact level-one Hecke modules and matched commuting controls for HF-02.

For weight 12*d, use the triangular integral cusp-form basis
Delta**j * E4**(3*(d-j)), j=1,...,d.  Its leading Fourier coefficients
are q**j with coefficient one.  Matrices act on column coordinates.

The modular-form structure and Hecke coefficient formula are documented in
William Stein, Modular Forms: A Computational Approach, Chapter 2:
https://www.wstein.org/books/modform/modform/level_one.html

These are exact arithmetic fixtures with public matrices.  Cryptographic
commitments and knowledge soundness belong to the surrounding experiment.
"""

from __future__ import annotations

from collections import deque

from research.heckefolds.hecke import (
    SOURCE, delta_qexp, eisenstein4_qexp, hecke_coefficient, series_product,
)


def _integer(value, name, minimum=None):
    if type(value) is not int or (minimum is not None and value < minimum):
        raise ValueError(f"{name} must be an integer" +
                         (f" at least {minimum}" if minimum is not None else ""))


def _prime_field(field):
    """Validate a prime field modulus below 2**64 using deterministic bases."""
    _integer(field, "field", 2)
    if field >= 2**64:
        raise ValueError("this fixture supports field moduli below 2**64")
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if field in small:
        return
    if any(field % p == 0 for p in small):
        raise ValueError("field must be prime")
    odd, shifts = field - 1, 0
    while odd % 2 == 0:
        odd //= 2
        shifts += 1
    for base in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if base % field == 0:
            continue
        value = pow(base, odd, field)
        if value in (1, field - 1):
            continue
        for _ in range(shifts - 1):
            value = value * value % field
            if value == field - 1:
                break
        else:
            raise ValueError("field must be prime")


def _matrix(matrix, name="matrix"):
    if not matrix or any(len(row) != len(matrix) for row in matrix):
        raise ValueError(f"{name} must be a nonempty square matrix")
    for row in matrix:
        for entry in row:
            _integer(entry, f"{name} entry")
    return len(matrix)


def identity(dimension):
    _integer(dimension, "dimension", 1)
    return [[int(i == j) for j in range(dimension)] for i in range(dimension)]


def reduce_matrix(matrix, field):
    _prime_field(field)
    _matrix(matrix)
    return [[entry % field for entry in row] for row in matrix]


def _matmul(left, right, field=None):
    d = len(left)
    result = [[sum(left[i][k] * right[k][j] for k in range(d))
               for j in range(d)] for i in range(d)]
    if field is not None:
        result = [[x % field for x in row] for row in result]
    return result


def matrix_multiply(left, right, field=None):
    if _matrix(left, "left") != _matrix(right, "right"):
        raise ValueError("matrix dimensions differ")
    if field is not None:
        _prime_field(field)
    return _matmul(left, right, field)


def matrix_linear_combination(coefficients, matrices, field):
    _prime_field(field)
    if not matrices or len(coefficients) != len(matrices):
        raise ValueError("each basis matrix needs one coefficient")
    d = _matrix(matrices[0])
    if any(_matrix(matrix) != d for matrix in matrices):
        raise ValueError("matrix dimensions differ")
    for coefficient in coefficients:
        _integer(coefficient, "coefficient")
    return [[sum(c * matrix[i][j] for c, matrix in zip(coefficients, matrices)) % field
             for j in range(d)] for i in range(d)]


def cusp_basis(dimension, max_degree):
    """Construct S_(12*d)'s basis with integer coefficients through max_degree."""
    _integer(dimension, "dimension", 1)
    _integer(max_degree, "max_degree", dimension)
    delta = delta_qexp(max_degree)
    e4 = eisenstein4_qexp(max_degree)
    e4_cubed = series_product(series_product(e4, e4, max_degree), e4, max_degree)
    one = [1] + [0] * max_degree
    delta_powers, e4_cubed_powers = [one], [one]
    for _ in range(dimension):
        delta_powers.append(series_product(delta_powers[-1], delta, max_degree))
        e4_cubed_powers.append(series_product(e4_cubed_powers[-1], e4_cubed, max_degree))
    return [series_product(delta_powers[j], e4_cubed_powers[dimension - j], max_degree)
            for j in range(1, dimension + 1)]


def hecke_matrix(index, basis, weight):
    """Extract a Hecke matrix through triangular integer back substitution."""
    _integer(index, "Hecke index", 1)
    d = len(basis)
    if d == 0 or any(len(series) <= d for series in basis):
        raise ValueError("the cusp basis has insufficient Fourier precision")
    if weight != 12 * d:
        raise ValueError("this basis must have weight 12 times its dimension")
    for j, series in enumerate(basis, 1):
        if any(series[:j]) or series[j] != 1:
            raise ValueError("the basis must have unit triangular Fourier pivots")
        if any(type(coefficient) is not int for coefficient in series):
            raise ValueError("Fourier coefficients must be exact integers")
    columns = []
    for series in basis:
        coordinates = []
        for n in range(1, d + 1):
            coefficient = hecke_coefficient(series, index, n, weight)
            coefficient -= sum(coordinates[j] * basis[j][n] for j in range(n - 1))
            coordinates.append(coefficient)
        columns.append(coordinates)
    return [[columns[j][i] for j in range(d)] for i in range(d)]


class _LinearSpan:
    """Incremental row elimination retaining coordinates in original vectors."""

    def __init__(self, field, width):
        self.field = field
        self.width = width
        self.rows = []
        self.vectors = []

    def decompose(self, vector):
        if len(vector) != self.width:
            raise ValueError("vector width does not match span")
        residual = [x % self.field for x in vector]
        coordinates = [0] * len(self.vectors)
        for pivot, row, representation in self.rows:
            factor = residual[pivot]
            if factor:
                residual = [(a - factor * b) % self.field for a, b in zip(residual, row)]
                coordinates = [(a + factor * b) % self.field
                               for a, b in zip(coordinates, representation)]
        return coordinates, residual

    def add(self, vector):
        coordinates, residual = self.decompose(vector)
        if not any(residual):
            return False, coordinates
        pivot = next(i for i, value in enumerate(residual) if value)
        inverse = pow(residual[pivot], -1, self.field)
        for _, _, representation in self.rows:
            representation.append(0)
        row = [x * inverse % self.field for x in residual]
        representation = [-c * inverse % self.field for c in coordinates] + [inverse]
        self.vectors.append([x % self.field for x in vector])
        self.rows.append((pivot, row, representation))
        self.rows.sort(key=lambda entry: entry[0])
        return True, None


def _flatten(matrix):
    return [entry for row in matrix for entry in row]


def minimal_polynomial(matrix, field):
    """Find the first dependence among I,A,A^2,... over the proof field."""
    _prime_field(field)
    d = _matrix(matrix)
    span = _LinearSpan(field, d * d)
    power = identity(d)
    for degree in range(d + 1):
        added, coordinates = span.add(_flatten(power))
        if not added:
            polynomial = [(-c) % field for c in coordinates] + [1]
            if len(polynomial) != degree + 1:
                raise AssertionError("power basis lost independence prematurely")
            return {"degree": degree, "coefficients_low_to_high": polynomial}
        power = _matmul(power, matrix, field)
    raise AssertionError("Cayley-Hamilton dimension bound failed")


def generated_algebra(generators, field):
    """Close the span of I under right multiplication by every generator.

    Original basis matrices are retained, so each reported generator-coordinate
    vector can be expanded directly and checked against its input matrix.
    """
    _prime_field(field)
    if not generators:
        raise ValueError("at least one generator is required")
    names = list(generators)
    d = _matrix(generators[names[0]])
    if any(_matrix(matrix) != d for matrix in generators.values()):
        raise ValueError("generator dimensions differ")
    reduced = {name: [[x % field for x in row] for row in matrix]
               for name, matrix in generators.items()}
    span = _LinearSpan(field, d * d)
    pending = deque([(identity(d), "I")])
    basis, words = [], []
    while pending:
        matrix, word = pending.popleft()
        added, _ = span.add(_flatten(matrix))
        if added:
            basis.append(matrix)
            words.append(word)
            for name, generator in reduced.items():
                pending.append((_matmul(matrix, generator, field), f"({word})*{name}"))
    coordinates = {}
    for name, matrix in reduced.items():
        coefficients, residual = span.decompose(_flatten(matrix))
        if any(residual):
            raise AssertionError("generator escaped generated algebra")
        coordinates[name] = coefficients
    closure_checks = 0
    for matrix in basis:
        for generator in reduced.values():
            _, residual = span.decompose(_flatten(_matmul(matrix, generator, field)))
            if any(residual):
                raise AssertionError("reported basis is not closed under generators")
            closure_checks += 1
    return {
        "dimension": len(basis),
        "basis_matrices": basis,
        "basis_words": words,
        "generator_coordinates": coordinates,
        "generator_closure_checks": closure_checks,
        "ambient_matrix_space_dimension": d * d,
    }


def build_module(dimension=2, field=65537, check_extra=4):
    """Derive T2,T3 on S_(12*d), verify extra coefficients, and reduce modulo p."""
    _integer(dimension, "dimension", 1)
    _integer(check_extra, "check_extra", 1)
    _prime_field(field)
    if dimension > 32 or check_extra > 64:
        raise ValueError("fixture bounds are dimension <= 32 and check_extra <= 64")
    check_through = dimension + check_extra
    max_degree = 3 * check_through
    basis = cusp_basis(dimension, max_degree)
    exact = {str(index): hecke_matrix(index, basis, 12 * dimension) for index in (2, 3)}
    checks = 0
    for name, matrix in exact.items():
        for column, series in enumerate(basis):
            for n in range(1, check_through + 1):
                actual = hecke_coefficient(series, int(name), n, 12 * dimension)
                expanded = sum(matrix[row][column] * basis[row][n] for row in range(dimension))
                if actual != expanded:
                    raise AssertionError(f"T{name}, column {column}, Fourier coefficient {n} failed")
                checks += 1
    if _matmul(exact["2"], exact["3"]) != _matmul(exact["3"], exact["2"]):
        raise AssertionError("exact Hecke generators failed commutation")
    reduced = {name: [[x % field for x in row] for row in matrix] for name, matrix in exact.items()}
    return {
        "schema": "heckefolds.hf02.module.v1",
        "family": "hecke",
        "source": SOURCE,
        "dimension": dimension,
        "weight": 12 * dimension,
        "field": field,
        "basis": [f"Delta^{j} * E4^{3 * (dimension - j)}" for j in range(1, dimension + 1)],
        "fourier_max_degree": max_degree,
        "check_through": check_through,
        "coefficient_identities": checks,
        "nonpivot_coefficient_identities": 2 * dimension * check_extra,
        "matrices_exact": exact,
        "matrices_mod_field": reduced,
        "commute_exactly": True,
        "minimal_polynomial_T2": minimal_polynomial(reduced["2"], field),
        "algebra": generated_algebra(reduced, field),
    }


def generic_commuting_module(dimension=2, field=65537):
    """A cyclic companion generator and a public affine polynomial in it.

    For d>=2 the companion polynomial is X**d-X-1. The d=1 case
    uses X-2. The second generator is 195660*I-48*C in both cases.
    """
    _integer(dimension, "dimension", 1)
    _prime_field(field)
    if dimension > 32:
        raise ValueError("fixture bound is dimension <= 32")
    coefficients = ([-2] if dimension == 1 else [-1, -1] + [0] * (dimension - 2))
    companion = [[0] * dimension for _ in range(dimension)]
    for j in range(dimension - 1):
        companion[j + 1][j] = 1
    for i in range(dimension):
        companion[i][-1] = -coefficients[i]
    second = [[195660 * int(i == j) - 48 * companion[i][j]
               for j in range(dimension)] for i in range(dimension)]
    exact = {"2": companion, "3": second}
    reduced = {name: [[x % field for x in row] for row in matrix] for name, matrix in exact.items()}
    algebra = generated_algebra(reduced, field)
    minimum = minimal_polynomial(reduced["2"], field)
    if algebra["dimension"] != dimension or minimum["degree"] != dimension:
        raise AssertionError("cyclic companion control lost its prescribed algebra dimension")
    return {
        "schema": "heckefolds.hf02.module.v1",
        "family": "generic_commuting_control",
        "dimension": dimension,
        "field": field,
        "matrices_exact": exact,
        "matrices_mod_field": reduced,
        "companion_polynomial_low_to_high": coefficients + [1],
        "commute_exactly": _matmul(companion, second) == _matmul(second, companion),
        "minimal_polynomial_T2": minimum,
        "algebra": algebra,
    }
