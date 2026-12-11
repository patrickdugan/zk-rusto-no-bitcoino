"""Interactive committed matrix proofs over the experimental Sigma backend.

Three canonical relations share the same signed input commitment/range phase.
The verifier owns the statement, challenge vectors and constraint construction.
All transcripts are interactive; reproducible seeds are fixture options only.
"""

from __future__ import annotations

import copy
from fractions import Fraction
from hashlib import sha256
from math import log2
from pathlib import Path
import random
import secrets
import sys

from . import sigma as s
from .cost_plan import PRIMES_11, plan_crt, compile_crt, _primes

_OLD = Path(__file__).resolve().parents[2] / "ramzk01"
if str(_OLD) not in sys.path:
    sys.path.insert(0, str(_OLD))
from ramzk.zetaproofs import soundness_bound

MAX_DIMENSION = 4
MAX_BITS = 16
MAX_PRIMES = 11


def _matrix(matrix, n=None, input_bits=None):
    if not isinstance(matrix, (list, tuple)) or not 1 <= len(matrix) <= MAX_DIMENSION:
        raise ValueError("matrix dimension must be 1..4")
    n = len(matrix) if n is None else n
    if len(matrix) != n:
        raise ValueError("matrix dimension mismatch")
    result = []
    for row in matrix:
        if not isinstance(row, (list, tuple)) or len(row) != n:
            raise ValueError("matrix must be square")
        for x in row:
            if type(x) is not int or abs(x).bit_length() > 80:
                raise ValueError("invalid matrix integer")
            if input_bits is not None:
                bound = 1 << (input_bits - 1)
                if not -bound <= x < bound:
                    raise ValueError("private entry exceeds declared signed range")
        result.append(tuple(row))
    return tuple(result)


def _hash(value):
    return sha256(s.encode_public(value)).hexdigest()


def _settings(C, mode, bits, primes, target_bits):
    if mode not in ("direct", "field", "crt"):
        raise ValueError("unknown private matrix mode")
    if type(bits) is not int or not 1 <= bits <= MAX_BITS:
        raise ValueError("input range must use 1..16 bits")
    if type(target_bits) is not int or not 1 <= target_bits <= 128:
        raise ValueError("algebraic target must be 1..128 bits")
    C = _matrix(C)
    n, M = len(C), 1 << (bits - 1)
    bound = n * M * M + max(abs(x) for row in C for x in row)
    if bound >= s.L:
        raise ValueError("integer residual can wrap modulo the group order")
    if mode == "crt":
        primes = _primes(PRIMES_11 if primes is None else primes)
        if len(primes) > MAX_PRIMES:
            raise ValueError("private backend accepts at most eleven prime shards")
        error = soundness_bound(bound, primes, 1)
        if error > Fraction(1, 2**target_bits):
            raise ValueError("prime portfolio misses the declared algebraic target")
    else:
        if primes not in (None, (), []):
            raise ValueError("prime shards belong only to CRT mode")
        primes = ()
        error = Fraction(0) if mode == "direct" else Fraction(1, s.L)
    statement = {"schema": "ramzk02.private_matrix.v1", "mode": mode,
                 "dimension": n, "input_bits": bits, "C": C,
                 "primes": tuple(primes), "algebraic_target_bits": target_bits,
                 "integer_residual_bound": bound}
    return statement, error


def _names(n):
    return tuple(f"{prefix}_{i}_{j}" for prefix in ("A", "B")
                 for i in range(n) for j in range(n))


def _schema(value, keys):
    if type(value) is not dict or len(value) != len(keys) or set(value) != set(keys):
        raise ValueError("public object schema mismatch")


def _sequence(value, count):
    if not isinstance(value, (list, tuple)) or len(value) != count:
        raise ValueError("public sequence length mismatch")


def _range_first_shape(value, bits):
    _schema(value, ("bits", "or"))
    _sequence(value["bits"], bits)
    _sequence(value["or"], bits)
    for point in value["bits"]:
        s.canonical_point(point)
    for item in value["or"]:
        _schema(item, ("T0", "T1"))
        s.canonical_point(item["T0"])
        s.canonical_point(item["T1"])


def _range_response_shape(value, bits):
    _schema(value, ("or",))
    _sequence(value["or"], bits)
    for item in value["or"]:
        _schema(item, ("c0", "c1", "s0", "s1"))
        for scalar in item.values():
            s.canonical_scalar(scalar)


def _freeze(value):
    # The caller validates all expected shapes before reaching this function.
    s.encode_public(value)
    return copy.deepcopy(value)


def _vectors(statement, value):
    n, mode = statement["dimension"], statement["mode"]
    count = 0 if mode == "direct" else 1 if mode == "field" else len(statement["primes"])
    _sequence(value, count)
    moduli = (s.L,) if mode == "field" else statement["primes"]
    result = []
    for vector, modulus in zip(value, moduli):
        _sequence(vector, n)
        if any(type(x) is not int or not 0 <= x < modulus for x in vector):
            raise ValueError("noncanonical challenge coordinate")
        result.append(tuple(vector))
    return tuple(result)


def _plan(statement, vectors):
    mode, n, C = statement["mode"], statement["dimension"], statement["C"]
    if mode == "crt":
        return plan_crt(C, statement["primes"], vectors, statement["input_bits"])
    inputs, auxiliaries, products, linear, derived = list(_names(n)), [], [], [], {}
    if mode == "direct":
        for i in range(n):
            for k in range(n):
                terms = {}
                for j in range(n):
                    z = f"Z_{i}_{j}_{k}"
                    auxiliaries.append(z)
                    products.append((f"A_{i}_{j}", f"B_{j}_{k}", z))
                    terms[z] = 1
                linear.append({"name": f"C_{i}_{k}", "terms": terms, "target": C[i][k]})
    else:
        r = vectors[0]
        for j in range(n):
            derived[f"V_{j}"] = {f"B_{j}_{k}": r[k] for k in range(n)}
        for i in range(n):
            terms = {}
            for j in range(n):
                z = f"Z_{i}_{j}"
                auxiliaries.append(z)
                products.append((f"A_{i}_{j}", f"V_{j}", z))
                terms[z] = 1
            linear.append({"name": f"C_r_{i}", "terms": terms,
                           "target": sum(C[i][k] * r[k] for k in range(n)) % s.L})
    return {"input_names": inputs, "auxiliary_names": auxiliaries, "products": products,
            "linear": linear, "ranges": {}, "derived": derived}


def _aux_ranges(plan):
    result = {}
    for name in plan["auxiliary_names"]:
        spec = plan["ranges"].get(name)
        if spec is None:
            continue
        if spec["kind"] == "signed":
            result[name] = {"name": name, "coefficient": 1, "constant": 0, "bits": spec["bits"]}
        else:
            bits = spec["bits"]
            shift = 1 << (bits - 1)
            result[name + ":lower"] = {"name": name, "coefficient": 1, "constant": -shift, "bits": bits}
            result[name + ":complement"] = {"name": name, "coefficient": -1,
                "constant": spec["upper_exclusive"] - 1 - shift, "bits": bits}
    return result


def _range_point(commitments, spec):
    return s.add(s.scale(spec["coefficient"], commitments[spec["name"]]),
                 s.scale(spec["constant"], s.G))


def _linear_point(commitments, row):
    names = list(row["terms"])
    return s.linear_combination([commitments[name] for name in names],
                                [row["terms"][name] for name in names], row["target"])


def input_digest(commitments, dimension, bits):
    _schema(commitments, _names(dimension))
    for point in commitments.values():
        s.canonical_point(point)
    return _hash({"domain": "ramzk02/input-commitments/v1", "dimension": dimension,
                  "input_bits": bits, "commitments": commitments})


class Verifier:
    """Stateful verifier whose public settings and challenge order stay fixed."""
    def __init__(self, C, mode="crt", input_bits=16, primes=None, fixture_rng=None,
                 expected_input_digest=None, algebraic_target_bits=128):
        self._statement, self.algebraic_error = _settings(C, mode, input_bits, primes, algebraic_target_bits)
        if expected_input_digest is not None and (type(expected_input_digest) is not str
                or len(expected_input_digest) != 64 or any(c not in "0123456789abcdef" for c in expected_input_digest)):
            raise ValueError("input anchor must be a lowercase SHA-256 digest")
        self._expected = expected_input_digest
        self._context = _hash(self._statement)
        self._rng = fixture_rng
        self._stage = "input_first"
        self._inputs = self._input_first = self._range_response = None
        self._vectors = self._plan = self._aux_first = self._range_specs = None
        self._commitments = None
        self._e_range = self._e_arith = None
        self._input_digest = None

    @property
    def statement(self):
        return copy.deepcopy(self._statement)

    @property
    def stage(self):
        return self._stage

    @property
    def commitment_digest(self):
        return self._input_digest

    def _expect(self, stage):
        if self._stage != stage:
            raise ValueError("verifier stage mismatch: expected " + stage)

    def _uniform(self, modulus):
        return secrets.randbelow(modulus) if self._rng is None else self._rng.randrange(modulus)

    def _context_check(self, value):
        if type(value) is not str or value != self._context:
            raise ValueError("statement context mismatch")

    def begin(self, message):
        self._expect("input_first")
        _schema(message, ("context", "commitments", "ranges"))
        self._context_check(message["context"])
        names, bits = _names(self._statement["dimension"]), self._statement["input_bits"]
        _schema(message["commitments"], names)
        _schema(message["ranges"], names)
        for name in names:
            s.canonical_point(message["commitments"][name])
            _range_first_shape(message["ranges"][name], bits)
        digest = input_digest(message["commitments"], self._statement["dimension"], bits)
        if self._expected is not None and self._expected != digest:
            raise ValueError("input commitment anchor mismatch")
        self._input_first = _freeze(message)
        self._inputs = self._input_first["commitments"]
        self._input_digest = digest
        self._e_range = self._uniform(s.L)
        self._stage = "input_response"
        return self._e_range

    def accept_ranges(self, message):
        self._expect("input_response")
        _schema(message, ("context", "ranges"))
        self._context_check(message["context"])
        names, bits = _names(self._statement["dimension"]), self._statement["input_bits"]
        _schema(message["ranges"], names)
        for name in names:
            _range_response_shape(message["ranges"][name], bits)
        self._range_response = _freeze(message)
        if not all(s.range_verify(self._inputs[name], bits, self._input_first["ranges"][name],
                                  self._e_range, self._range_response["ranges"][name]) for name in names):
            self._stage = "rejected"
            return None
        mode, n = self._statement["mode"], self._statement["dimension"]
        moduli = () if mode == "direct" else (s.L,) if mode == "field" else self._statement["primes"]
        self._vectors = tuple(tuple(self._uniform(p) for _ in range(n)) for p in moduli)
        self._plan = _plan(self._statement, self._vectors)
        self._range_specs = _aux_ranges(self._plan)
        self._stage = "arithmetic_first"
        return {"context": self._context, "mode": mode, "vectors": copy.deepcopy(self._vectors)}

    def arithmetic_challenge(self, message):
        self._expect("arithmetic_first")
        _schema(message, ("context", "aux", "multiplication", "linear", "ranges"))
        self._context_check(message["context"])
        plan = self._plan
        _schema(message["aux"], plan["auxiliary_names"])
        for point in message["aux"].values():
            s.canonical_point(point)
        _sequence(message["multiplication"], len(plan["products"]))
        for first in message["multiplication"]:
            _schema(first, ("T1", "T2"))
            s.canonical_point(first["T1"])
            s.canonical_point(first["T2"])
        _sequence(message["linear"], len(plan["linear"]))
        for first in message["linear"]:
            _schema(first, ("T",))
            s.canonical_point(first["T"])
        _schema(message["ranges"], self._range_specs)
        for name, spec in self._range_specs.items():
            _range_first_shape(message["ranges"][name], spec["bits"])
        self._aux_first = _freeze(message)
        self._commitments = {**self._inputs, **self._aux_first["aux"]}
        for name, terms in plan.get("derived", {}).items():
            self._commitments[name] = s.linear_combination([self._inputs[k] for k in terms], list(terms.values()))
        self._e_arith = self._uniform(s.L)
        self._stage = "arithmetic_response"
        return self._e_arith

    def finish(self, message):
        self._expect("arithmetic_response")
        _schema(message, ("context", "multiplication", "linear", "ranges"))
        self._context_check(message["context"])
        plan, first, commitments = self._plan, self._aux_first, self._commitments
        _sequence(message["multiplication"], len(plan["products"]))
        for response in message["multiplication"]:
            _schema(response, ("u", "v", "w"))
            for value in response.values():
                s.canonical_scalar(value)
        _sequence(message["linear"], len(plan["linear"]))
        for response in message["linear"]:
            _schema(response, ("s",))
            s.canonical_scalar(response["s"])
        _schema(message["ranges"], self._range_specs)
        for name, spec in self._range_specs.items():
            _range_response_shape(message["ranges"][name], spec["bits"])
        responses = _freeze(message)
        accepted = all(s.range_verify(_range_point(commitments, spec), spec["bits"], first["ranges"][name],
                                      self._e_arith, responses["ranges"][name]) for name, spec in self._range_specs.items())
        if accepted:
            accepted = all(s.mul_verify(commitments[a], commitments[b], commitments[z], mf, self._e_arith, mr)
                           for (a, b, z), mf, mr in zip(plan["products"], first["multiplication"], responses["multiplication"]))
        if accepted:
            accepted = all(s.linear_verify(_linear_point(commitments, row), lf, self._e_arith, lr)
                           for row, lf, lr in zip(plan["linear"], first["linear"], responses["linear"]))
        self._stage = "accepted" if accepted else "rejected"
        return accepted


class Prover:
    def __init__(self, A, B, statement, fixture_rng=None, input_blindings=None):
        _schema(statement, ("schema", "mode", "dimension", "input_bits", "C", "primes",
                            "algebraic_target_bits", "integer_residual_bound"))
        normalized, _ = _settings(statement["C"], statement["mode"], statement["input_bits"],
                                  statement["primes"], statement["algebraic_target_bits"])
        if normalized != statement:
            raise ValueError("prover statement differs from canonical settings")
        self._statement = copy.deepcopy(normalized)
        n, bits = normalized["dimension"], normalized["input_bits"]
        self._A, self._B = _matrix(A, n, bits), _matrix(B, n, bits)
        self._context = _hash(normalized)
        self._rng = fixture_rng
        self._stage = "input_first"
        self._values = {f"{prefix}_{i}_{j}": matrix[i][j] for prefix, matrix in (("A", self._A), ("B", self._B))
                        for i in range(n) for j in range(n)}
        if input_blindings is not None:
            _schema(input_blindings, _names(n))
            for blind in input_blindings.values():
                s.canonical_scalar(blind)
        self._provided_blindings = copy.deepcopy(input_blindings)
        self._blinds = self._commitments = self._input_states = None
        self._mul_states = self._lin_states = self._aux_states = None

    def _expect(self, stage):
        if self._stage != stage:
            raise ValueError("prover stage mismatch: expected " + stage)

    def input_first(self):
        self._expect("input_first")
        names, bits = _names(self._statement["dimension"]), self._statement["input_bits"]
        self._blinds = ({name: s.scalar(self._rng) for name in names} if self._provided_blindings is None
                        else copy.deepcopy(self._provided_blindings))
        self._commitments = {name: s.commit(self._values[name], self._blinds[name]) for name in names}
        pairs = {name: s.range_first(self._values[name], self._blinds[name], bits, self._rng) for name in names}
        self._input_states = {name: pair[1] for name, pair in pairs.items()}
        self._stage = "input_challenge"
        return {"context": self._context, "commitments": copy.deepcopy(self._commitments),
                "ranges": {name: pair[0] for name, pair in pairs.items()}}

    def input_response(self, challenge):
        self._expect("input_challenge")
        challenge = s.canonical_scalar(challenge)
        result = {"context": self._context,
                  "ranges": {name: s.range_respond(state, challenge) for name, state in self._input_states.items()}}
        self._stage = "vectors"
        return result

    def arithmetic_first(self, challenge_record):
        self._expect("vectors")
        _schema(challenge_record, ("context", "mode", "vectors"))
        if challenge_record["context"] != self._context or challenge_record["mode"] != self._statement["mode"]:
            raise ValueError("challenge context mismatch")
        vectors = _vectors(self._statement, challenge_record["vectors"])
        plan = _plan(self._statement, vectors)
        if self._statement["mode"] == "crt":
            compiled = compile_crt(self._A, self._B, self._statement["C"], self._statement["primes"],
                                   vectors, self._statement["input_bits"])
            self._values.update(compiled["auxiliaries"])
        else:
            for name, terms in plan.get("derived", {}).items():
                self._values[name] = sum(c * self._values[k] for k, c in terms.items()) % s.L
                self._blinds[name] = sum(c * self._blinds[k] for k, c in terms.items()) % s.L
                self._commitments[name] = s.linear_combination([self._commitments[k] for k in terms], list(terms.values()))
            for a, b, z in plan["products"]:
                self._values[z] = self._values[a] * self._values[b] % s.L
        for name in plan["auxiliary_names"]:
            self._blinds[name] = s.scalar(self._rng)
            self._commitments[name] = s.commit(self._values[name], self._blinds[name])
        mpairs = [s.mul_first(self._values[a], self._blinds[a], self._commitments[b],
                             self._blinds[b], self._blinds[z], self._rng) for a, b, z in plan["products"]]
        lpairs = [s.linear_first(sum(c * self._blinds[name] for name, c in row["terms"].items()) % s.L, self._rng)
                  for row in plan["linear"]]
        rpairs = {}
        for name, spec in _aux_ranges(plan).items():
            value = spec["coefficient"] * self._values[spec["name"]] + spec["constant"]
            blinding = spec["coefficient"] * self._blinds[spec["name"]] % s.L
            rpairs[name] = s.range_first(value, blinding, spec["bits"], self._rng)
        self._mul_states = tuple(pair[1] for pair in mpairs)
        self._lin_states = tuple(pair[1] for pair in lpairs)
        self._aux_states = {name: pair[1] for name, pair in rpairs.items()}
        self._stage = "arithmetic_challenge"
        return {"context": self._context,
                "aux": {name: self._commitments[name] for name in plan["auxiliary_names"]},
                "multiplication": tuple(pair[0] for pair in mpairs),
                "linear": tuple(pair[0] for pair in lpairs),
                "ranges": {name: pair[0] for name, pair in rpairs.items()}}

    def arithmetic_response(self, challenge):
        self._expect("arithmetic_challenge")
        challenge = s.canonical_scalar(challenge)
        self._stage = "finished"
        return {"context": self._context,
                "multiplication": tuple(s.mul_respond(state, challenge) for state in self._mul_states),
                "linear": tuple(s.linear_respond(state, challenge) for state in self._lin_states),
                "ranges": {name: s.range_respond(state, challenge) for name, state in self._aux_states.items()}}


def _counter_add(target, delta):
    for key, value in delta.items():
        target[key] = target.get(key, 0) + value


def execute(A, B, C, mode="crt", input_bits=16, primes=None, fixture_seed=None):
    prng = None if fixture_seed is None else random.Random(fixture_seed ^ 0x50524F564552)
    vrng = None if fixture_seed is None else random.Random(fixture_seed ^ 0x5645524946494552)
    verifier = Verifier(C, mode, input_bits, primes, fixture_rng=vrng)
    prover = Prover(A, B, verifier.statement, fixture_rng=prng)
    pcost, vcost, messages = {}, {}, {}
    def phase(owner, method, *args):
        s.reset_counts()
        value = method(*args)
        _counter_add(pcost if owner == "prover" else vcost, s.counts())
        return value
    messages["input_first"] = phase("prover", prover.input_first)
    messages["input_challenge"] = phase("verifier", verifier.begin, messages["input_first"])
    messages["input_response"] = phase("prover", prover.input_response, messages["input_challenge"])
    messages["vector_challenge"] = phase("verifier", verifier.accept_ranges, messages["input_response"])
    if messages["vector_challenge"] is None:
        raise AssertionError("generated signed input proof failed")
    messages["arithmetic_first"] = phase("prover", prover.arithmetic_first, messages["vector_challenge"])
    messages["arithmetic_challenge"] = phase("verifier", verifier.arithmetic_challenge, messages["arithmetic_first"])
    messages["arithmetic_response"] = phase("prover", prover.arithmetic_response, messages["arithmetic_challenge"])
    accepted = phase("verifier", verifier.finish, messages["arithmetic_response"])
    encoded = s.encode_public(messages)
    prover_parts = [messages[k] for k in ("input_first", "input_response", "arithmetic_first", "arithmetic_response")]
    prover_wire = s.encode_public(prover_parts)
    plan = verifier._plan
    input_or = 2 * len(C) ** 2 * input_bits
    auxiliary_or = sum(spec["bits"] for spec in _aux_ranges(plan).values())
    error = verifier.algebraic_error
    return {"mode": mode, "dimension": len(C), "input_bits": input_bits,
            "accepted": accepted, "input_commitment_digest": verifier.commitment_digest,
            "integer_residual_bound": verifier.statement["integer_residual_bound"],
            "algebraic_error": {"numerator": str(error.numerator), "denominator": str(error.denominator)},
            "algebraic_error_bits_approx": round(log2(error.denominator) - log2(error.numerator), 6) if error else None,
            "component_counts": {"input_commitments": 2 * len(C) ** 2,
                "auxiliary_commitments": len(plan["auxiliary_names"]),
                "multiplication_proofs": len(plan["products"]), "linear_proofs": len(plan["linear"]),
                "input_bit_or_proofs": input_or, "auxiliary_bit_or_proofs": auxiliary_or,
                "total_bit_or_proofs": input_or + auxiliary_or},
            "prover_native_calls": pcost, "verifier_native_calls": vcost,
            "prover_tagged_json_bytes": len(prover_wire),
            "full_transcript_tagged_json_bytes": len(encoded),
            "transcript_sha256": sha256(encoded).hexdigest(),
            "fixture_seeded": fixture_seed is not None,
            "security_scope": "interactive classical honest-verifier ZK composition; discrete-log binding; no Fiat-Shamir/PQ claim"}


def _matmul(A, B):
    n = len(A)
    return [[sum(A[i][j] * B[j][k] for j in range(n)) for k in range(n)] for i in range(n)]


def adversarial_checks():
    """Deterministic rejection fixtures, returning only their boolean results."""
    A, B = [[1, -2], [3, 4]], [[5, 6], [-7, 7]]
    C, checks = _matmul(A, B), {}

    class Challenges:
        def __init__(self, values):
            self.values = iter(values)

        def randrange(self, modulus):
            value = next(self.values)
            assert 0 <= value < modulus
            return value

    def pair(mode="direct", vrng=None):
        verifier = Verifier(C, mode, 4, fixture_rng=random.Random(17) if vrng is None else vrng)
        return Prover(A, B, verifier.statement, fixture_rng=random.Random(19)), verifier

    def rejected(action):
        try:
            action()
        except ValueError:
            return True
        return False

    false_C = copy.deepcopy(C)
    false_C[0][0] += 1
    for mode in ("direct", "field", "crt"):
        checks["false_C_rejected_" + mode] = not execute(A, B, false_C, mode, 4, fixture_seed=29)["accepted"]

    prover, verifier = pair()
    checks["wrong_stage_rejected"] = rejected(lambda: verifier.accept_ranges({}))
    first = prover.input_first()
    bad = copy.deepcopy(first)
    bad["ranges"].pop("A_0_0")
    checks["missing_input_range_rejected"] = rejected(lambda: verifier.begin(bad))
    bad = copy.deepcopy(first)
    bad["context"] = "0" * 64
    checks["altered_context_rejected"] = rejected(lambda: verifier.begin(bad))
    changed = Verifier(C, "field", 4)
    checks["changed_mode_rejected"] = rejected(lambda: changed.begin(first))
    first["commitments"]["A_0_0"] = s.add(first["commitments"]["A_0_0"], s.G)
    e = verifier.begin(first)
    checks["altered_input_commitment_rejected"] = verifier.accept_ranges(prover.input_response(e)) is None

    prover, verifier = pair("crt")
    first = prover.input_first()
    changed = Verifier(C, "crt", 4, primes=tuple(reversed(PRIMES_11)))
    checks["changed_prime_schedule_rejected"] = rejected(lambda: changed.begin(first))
    e = verifier.begin(first)
    first["commitments"]["A_0_0"] = s.G
    vectors = verifier.accept_ranges(prover.input_response(e))
    arithmetic = prover.arithmetic_first(vectors)
    for key in ("aux", "ranges", "multiplication"):
        bad = copy.deepcopy(arithmetic)
        if type(bad[key]) is dict:
            bad[key].pop(next(iter(bad[key])))
        else:
            bad[key] = bad[key][:-1]
        checks["missing_crt_" + key + "_rejected"] = rejected(lambda: verifier.arithmetic_challenge(bad))
    e = verifier.arithmetic_challenge(arithmetic)
    arithmetic["aux"].clear()
    arithmetic["ranges"].clear()
    checks["caller_mutations_after_first_messages_ignored"] = verifier.finish(prover.arithmetic_response(e))

    prover, one = pair(vrng=Challenges([3]))
    two = Verifier(C, "direct", 4, fixture_rng=Challenges([5]))
    first = prover.input_first()
    one.begin(first)
    two.begin(first)
    checks["input_response_replay_rejected"] = two.accept_ranges(prover.input_response(3)) is None

    prover, one = pair(vrng=Challenges([3, 5]))
    two = Verifier(C, "direct", 4, fixture_rng=Challenges([3, 7]))
    first = prover.input_first()
    one.begin(first)
    two.begin(first)
    response = prover.input_response(3)
    vectors = one.accept_ranges(response)
    two.accept_ranges(response)
    arithmetic = prover.arithmetic_first(vectors)
    one.arithmetic_challenge(arithmetic)
    two.arithmetic_challenge(arithmetic)
    response = prover.arithmetic_response(5)
    checks["arithmetic_response_replay_rejected"] = not two.finish(response)
    response["multiplication"][0]["u"] = (response["multiplication"][0]["u"] + 1) % s.L
    checks["altered_response_scalar_rejected"] = not one.finish(response)
    assert all(checks.values())
    return checks


def run_experiment():
    rows = []
    for n in (2, 4):
        rng = random.Random(2026121102 + n)
        A = [[rng.randrange(-32768, 32768) for _ in range(n)] for _ in range(n)]
        B = [[rng.randrange(-32768, 32768) for _ in range(n)] for _ in range(n)]
        C = _matmul(A, B)
        for mode in ("direct", "field", "crt"):
            row = execute(A, B, C, mode=mode, input_bits=16, fixture_seed=2026121102 + n)
            assert row["accepted"]
            rows.append(row)
    return {"schema": "ramzk02.private_matrix_execution.v1",
            "execution_layer": "interactive_Ristretto255_commitment_and_Sigma_protocol",
            "rows": rows, "witness_values_in_saved_transcript": False,
            "raw_transcripts_saved": False, "all_honest_accepted": all(row["accepted"] for row in rows),
            "adversarial_checks": adversarial_checks(),
            "statement_schedule": ["fixed input commitments and signed-range first messages",
                "fresh verifier range challenge", "verified range responses",
                "fresh independent Freivalds vectors", "auxiliary commitments and proof first messages",
                "fresh verifier arithmetic challenge", "verified arithmetic responses"],
            "default_randomness": "OS-backed uniform samples; seeds only in reproducibility fixtures",
            "post_quantum": False, "fiat_shamir": False,
            "malicious_verifier_zero_knowledge_proved": False,
            "knowledge_composition_scope": "standard sequential Sigma extraction under discrete-log binding; written analysis, no formal machine proof"}
