"""Exact Hecke arithmetic fixtures for the HF-01 research experiment.

The basis is (Delta * E4**3, Delta**2) in the level-one cusp space S_24,
using E4 = 1 + 240 * sum_{n>=1} sigma_3(n) q**n.  Series store the
coefficient of q**n at index n, including the constant coefficient.

Source: William Stein, Modular Forms: A Computational Approach,
"Modular Forms of Level 1", Proposition 2.4, Theorem 2.14, the Hecke
coefficient formula, Proposition 2.29, and Corollary 2.30:
https://www.wstein.org/books/modform/modform/level_one.html

All calculations here use exact Python integers.  These are arithmetic
fixtures; they implement no commitment, zero-knowledge, or proof protocol.
"""

from __future__ import annotations

import json
from math import comb, gcd, isqrt


SOURCE = "https://www.wstein.org/books/modform/modform/level_one.html"
HECKE_INDICES = (2, 3, 4, 6, 8, 9)


def _integer_at_least(value: int, lower: int, name: str) -> None:
    if type(value) is not int or value < lower:
        raise ValueError(f"{name} must be an integer at least {lower}")


def series_product(a: list[int], b: list[int], max_degree: int) -> list[int]:
    """Multiply finite series and retain degrees through max_degree."""
    _integer_at_least(max_degree, 0, "max_degree")
    result = [0] * (max_degree + 1)
    for i, ai in enumerate(a[: max_degree + 1]):
        if ai:
            for j, bj in enumerate(b[: max_degree - i + 1]):
                if bj:
                    result[i + j] += ai * bj
    return result


def delta_qexp(max_degree: int) -> list[int]:
    """Return q * product_{m>=1} (1-q**m)**24 through q**max_degree."""
    _integer_at_least(max_degree, 0, "max_degree")
    if max_degree == 0:
        return [0]
    product_degree = max_degree - 1
    coefficients = [1] + [0] * product_degree
    for m in range(1, product_degree + 1):
        next_coefficients = coefficients.copy()
        for j in range(1, min(24, product_degree // m) + 1):
            factor = (-1) ** j * comb(24, j)
            shift = m * j
            for i in range(product_degree - shift + 1):
                next_coefficients[i + shift] += factor * coefficients[i]
        coefficients = next_coefficients
    return [0] + coefficients


def eisenstein4_qexp(max_degree: int) -> list[int]:
    """Return E4 normalized to constant coefficient one."""
    _integer_at_least(max_degree, 0, "max_degree")
    coefficients = [1] + [0] * max_degree
    for divisor in range(1, max_degree + 1):
        contribution = 240 * divisor**3
        for n in range(divisor, max_degree + 1, divisor):
            coefficients[n] += contribution
    return coefficients


def s24_basis(max_degree: int) -> list[list[int]]:
    """Return the integral basis (Delta E4**3, Delta**2)."""
    _integer_at_least(max_degree, 2, "max_degree")
    delta = delta_qexp(max_degree)
    e4 = eisenstein4_qexp(max_degree)
    e4_cubed = series_product(
        series_product(e4, e4, max_degree), e4, max_degree
    )
    return [
        series_product(delta, e4_cubed, max_degree),
        series_product(delta, delta, max_degree),
    ]


def hecke_coefficient(series: list[int], m: int, n: int, weight: int) -> int:
    """Compute a_n(T_m f) directly from Fourier coefficients of f.

    The d=1 summand needs a_{m*n}; insufficient precision raises ValueError.
    """
    _integer_at_least(m, 1, "m")
    _integer_at_least(n, 1, "n")
    _integer_at_least(weight, 2, "weight")
    if m * n >= len(series):
        raise ValueError(
            f"need q-expansion through degree {m*n}, have {len(series)-1}"
        )
    common = gcd(m, n)
    return sum(
        divisor ** (weight - 1) * series[m * n // (divisor * divisor)]
        for divisor in range(1, common + 1)
        if common % divisor == 0
    )


def hecke_matrix_s24(m: int, basis: list[list[int]]) -> list[list[int]]:
    """Extract T_m from coefficients q and q**2; columns are basis images."""
    if (
        len(basis) != 2
        or any(len(series) < 3 for series in basis)
        or basis[0][0:2] != [0, 1]
        or basis[1][0:3] != [0, 0, 1]
    ):
        raise ValueError("expected the triangular basis (Delta E4**3, Delta**2)")
    columns = []
    for series in basis:
        c1 = hecke_coefficient(series, m, 1, 24)
        c2 = hecke_coefficient(series, m, 2, 24) - basis[0][2] * c1
        columns.append([c1, c2])
    return [[columns[column][row] for column in range(2)] for row in range(2)]


def matmul(a: list[list[int]], b: list[list[int]]) -> list[list[int]]:
    """Multiply two exact 2-by-2 matrices."""
    if any(len(matrix) != 2 or any(len(row) != 2 for row in matrix) for matrix in (a, b)):
        raise ValueError("expected two 2-by-2 matrices")
    return [[sum(a[i][k] * b[k][j] for k in range(2)) for j in range(2)] for i in range(2)]


def _matrix_add_scaled(
    a: list[list[int]], b: list[list[int]], scale: int
) -> list[list[int]]:
    return [[a[i][j] + scale * b[i][j] for j in range(2)] for i in range(2)]


def _check_prime_field(field: int) -> None:
    _integer_at_least(field, 2, "field")
    if any(field % divisor == 0 for divisor in range(2, isqrt(field) + 1)):
        raise ValueError("field must be prime")


def quotient_multiply(
    left: list[int] | tuple[int, int],
    right: list[int] | tuple[int, int],
    field: int = 101,
    trace: int = 1080,
    determinant: int = -20468736,
) -> list[int]:
    """Multiply coefficient pairs modulo X**2 - trace*X + determinant.

    With the default S24 T2 parameters, X**2 = 1080*X + 20468736.
    The quotient algebra can contain zero divisors even though the base
    field is prime. No diagonalization or invertibility is assumed.
    """
    _check_prime_field(field)
    if len(left) != 2 or len(right) != 2:
        raise ValueError("quotient elements require two coefficients")
    if any(type(value) is not int for value in (*left, *right, trace, determinant)):
        raise ValueError("quotient coefficients and parameters must be integers")
    a0, a1 = left
    b0, b1 = right
    return [
        (a0 * b0 - determinant * a1 * b1) % field,
        (a0 * b1 + a1 * b0 + trace * a1 * b1) % field,
    ]


def _matrix_mod(matrix: list[list[int]], field: int) -> list[list[int]]:
    return [[value % field for value in row] for row in matrix]


def _matrix_power_mod(matrix: list[list[int]], exponent: int, field: int) -> list[list[int]]:
    result = [[1, 0], [0, 1]]
    power = _matrix_mod(matrix, field)
    while exponent:
        if exponent & 1:
            result = _matrix_mod(matmul(result, power), field)
        exponent >>= 1
        if exponent:
            power = _matrix_mod(matmul(power, power), field)
    return result


def _word_fixtures() -> list[str]:
    """Use an explicit 32-bit LCG solely to select reproducible test words."""
    state = 0x48463031
    words = []
    for index in range(32):
        length = 1 + 63 * index // 31
        letters = []
        for _ in range(length):
            state = (1664525 * state + 1013904223) & 0xFFFFFFFF
            letters.append("3" if state >> 31 else "2")
        words.append("".join(letters))
    return words


def verify_quotient_words(field: int = 101) -> dict:
    """Cross-check quotient and two dense evaluations of 32 public words.

    Each family has generators C and 195660*I - 48*C. Its own exact
    characteristic polynomial defines the two-dimensional quotient. The
    grouped dense comparator exponentiates both generators separately and
    multiplies the results. Equality checks carry no performance claim.
    """
    _check_prime_field(field)
    hecke_basis = s24_basis(6)
    hecke = hecke_matrix_s24(2, hecke_basis)
    hecke_second = hecke_matrix_s24(3, hecke_basis)
    identity = [[1, 0], [0, 1]]
    words = _word_fixtures()
    families = {}
    for name, base in (("hecke", hecke), ("generic_commuting_control", [[2, 1], [1, 1]])):
        trace = base[0][0] + base[1][1]
        determinant = base[0][0] * base[1][1] - base[0][1] * base[1][0]
        second = (
            hecke_second
            if name == "hecke"
            else _matrix_add_scaled([[195660, 0], [0, 195660]], base, -48)
        )
        matrices = {"2": _matrix_mod(base, field), "3": _matrix_mod(second, field)}
        pairs = {"2": [0, 1], "3": [195660 % field, -48 % field]}
        if base[0][1] % field == 0:
            raise AssertionError("fixture must keep I and C linearly independent")
        if _matrix_mod(matmul(matrices["2"], matrices["3"]), field) != _matrix_mod(
            matmul(matrices["3"], matrices["2"]), field
        ):
            raise AssertionError("fixture generators must commute")
        cases = []
        for index, word in enumerate(words):
            dense = [row.copy() for row in identity]
            pair = [1, 0]
            for letter in word:
                dense = _matrix_mod(matmul(dense, matrices[letter]), field)
                pair = quotient_multiply(pair, pairs[letter], field, trace, determinant)
            expanded = _matrix_mod(
                _matrix_add_scaled([[pair[0], 0], [0, pair[0]]], base, pair[1]), field
            )
            grouped = _matrix_mod(
                matmul(
                    _matrix_power_mod(matrices["2"], word.count("2"), field),
                    _matrix_power_mod(matrices["3"], word.count("3"), field),
                ),
                field,
            )
            if expanded != dense or grouped != dense:
                raise AssertionError(f"{name} word {index} has inconsistent evaluations")
            cases.append(
                {
                    "word_index": index,
                    "length": len(word),
                    "generator_2_count": word.count("2"),
                    "generator_3_count": word.count("3"),
                    "quotient_coefficients": pair,
                    "dense_product": dense,
                }
            )
        families[name] = {
            "quotient_dimension": 2,
            "characteristic_polynomial_low_to_high_over_integers": [determinant, -trace, 1],
            "base_matrix_mod_field": matrices["2"],
            "second_matrix_mod_field": matrices["3"],
            "quotient_vs_sequential_dense_checks": len(cases),
            "grouped_power_vs_sequential_dense_checks": len(cases),
            "cases": cases,
        }
    return {
        "schema": "heckefolds.hf01.quotient-words.v1",
        "field": field,
        "word_count": len(words),
        "minimum_word_length": min(map(len, words)),
        "maximum_word_length": max(map(len, words)),
        "total_word_letters": sum(map(len, words)),
        "word_generation": "LCG32 seed 0x48463031; a=1664525; c=1013904223; top bit selects generator",
        "words": words,
        "families": families,
        "interpretation": "exact public-word equality experiment; no performance or commitment claim",
    }


def build_fixture(check_through: int = 16) -> dict:
    """Build and verify a deterministic JSON-compatible arithmetic receipt.

    T_m is derived using two coefficients. Every coefficient through
    check_through is then compared with the independent divisor-sum formula.
    The nonpivot count records only degrees 3 and higher.
    """
    _integer_at_least(check_through, 3, "check_through")
    max_degree = max(HECKE_INDICES) * check_through
    basis = s24_basis(max_degree)
    matrices = {m: hecke_matrix_s24(m, basis) for m in HECKE_INDICES}
    coefficient_checks = 0
    for m, matrix in matrices.items():
        for column, series in enumerate(basis):
            for n in range(1, check_through + 1):
                direct = hecke_coefficient(series, m, n, 24)
                from_matrix = sum(matrix[row][column] * basis[row][n] for row in range(2))
                if direct != from_matrix:
                    raise AssertionError(f"T_{m}, basis {column}, coefficient q^{n} differs")
                coefficient_checks += 1
    identity = [[1, 0], [0, 1]]
    relations = {
        "T2_squared_equals_T4_plus_2pow23_I": matmul(matrices[2], matrices[2])
        == _matrix_add_scaled(matrices[4], identity, 2**23),
        "T2_T4_equals_T8_plus_2pow23_T2": matmul(matrices[2], matrices[4])
        == _matrix_add_scaled(matrices[8], matrices[2], 2**23),
        "T3_squared_equals_T9_plus_3pow23_I": matmul(matrices[3], matrices[3])
        == _matrix_add_scaled(matrices[9], identity, 3**23),
        "T2_T3_equals_T6": matmul(matrices[2], matrices[3]) == matrices[6],
        "T3_T2_equals_T6": matmul(matrices[3], matrices[2]) == matrices[6],
        "T2_T3_commute": matmul(matrices[2], matrices[3]) == matmul(matrices[3], matrices[2]),
        "T3_equals_195660_I_minus_48_T2": matrices[3]
        == _matrix_add_scaled([[195660, 0], [0, 195660]], matrices[2], -48),
        "T2_squared_equals_1080_T2_plus_20468736_I": matmul(matrices[2], matrices[2])
        == _matrix_add_scaled([[20468736, 0], [0, 20468736]], matrices[2], 1080),
    }
    if not all(relations.values()):
        raise AssertionError("an exact Hecke matrix identity failed")

    delta = delta_qexp(max_degree)
    eigenvalue_checks = 0
    for m in HECKE_INDICES:
        for n in range(1, check_through + 1):
            if hecke_coefficient(delta, m, n, 12) != delta[m] * delta[n]:
                raise AssertionError(f"Delta eigenvalue check failed for m={m}, n={n}")
            eigenvalue_checks += 1
    tau_relations = {
        "tau4_equals_tau2_squared_minus_2pow11": delta[4] == delta[2] ** 2 - 2**11,
        "tau8_equals_tau2_tau4_minus_2pow11_tau2": delta[8]
        == delta[2] * delta[4] - 2**11 * delta[2],
        "tau9_equals_tau3_squared_minus_3pow11": delta[9] == delta[3] ** 2 - 3**11,
        "tau6_equals_tau2_tau3": delta[6] == delta[2] * delta[3],
    }
    if not all(tau_relations.values()):
        raise AssertionError("an exact tau identity failed")
    t2 = matrices[2]
    t2_mod_3 = _matrix_mod(t2, 3)
    characteristic_three = {
        "field": 3,
        "T2": t2_mod_3,
        "nonzero": any(value != 0 for row in t2_mod_3 for value in row),
        "square_zero": _matrix_mod(matmul(t2_mod_3, t2_mod_3), 3) == [[0, 0], [0, 0]],
        "equals_nilpotent_Jordan_block": t2_mod_3 == [[0, 1], [0, 0]],
    }
    if not all(characteristic_three[key] for key in ("nonzero", "square_zero", "equals_nilpotent_Jordan_block")):
        raise AssertionError("characteristic-three fixture failed")
    return {
        "schema": "heckefolds.hf01.hecke-fixtures.v1",
        "arithmetic": "exact Python integers",
        "source": SOURCE,
        "q_expansion_max_degree": max_degree,
        "s24": {
            "weight": 24,
            "dimension": 2,
            "basis": ["Delta * E4^3", "Delta^2"],
            "e4_normalization": "constant coefficient one",
            "basis_coefficients_q0_through_q8": [series[:9] for series in basis],
            "matrices": {str(m): matrices[m] for m in HECKE_INDICES},
            "b_for_T2": 2**23,
            "T2_characteristic_polynomial_low_to_high": [
                t2[0][0] * t2[1][1] - t2[0][1] * t2[1][0],
                -(t2[0][0] + t2[1][1]),
                1,
            ],
            "check_through": check_through,
            "coefficient_identities": coefficient_checks,
            "nonpivot_coefficient_identities": len(HECKE_INDICES) * 2 * (check_through - 2),
            "relations": relations,
            "characteristic_three": characteristic_three,
        },
        "delta12": {
            "weight": 12,
            "dimension": 1,
            "tau": {str(n): delta[n] for n in range(1, 13)},
            "eigenvalue_coefficient_identities": eigenvalue_checks,
            "relations": tau_relations,
        },
    }


if __name__ == "__main__":
    print(json.dumps(build_fixture(), indent=2, sort_keys=True))
