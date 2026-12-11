"""HFC-01: bounded arithmetic circuits and exact relaxed-R1CS reference folds.

Every witness is available to the native verifier. Shape digests identify
serialization; they provide no polynomial commitment or proof protocol.
The field is the Goldilocks base field used by the HF circuit adapters.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import re


P = 18446744069414584321
PROGRAM_SCHEMA = "heckefolds.hfc01.program.v1"
INSTANCE_SCHEMA = "heckefolds.hfc01.relaxed-instance.v1"
PLAN_SCHEMA = "heckefolds.hfc01.public-plan.v1"
LOWERING = "sparse-r1cs-goldilocks-v1"
MAX_BYTES = 1_048_576
MAX_NODES = 4096
MAX_INPUTS = 256
MAX_ASSERTIONS = 4096
MAX_OUTPUTS = 256
MAX_CHAIN = 256
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")


def canonical(value):
    if type(value) is not int or not 0 <= value < P:
        raise ValueError("expected canonical Goldilocks field element")
    return value


def exact_keys(value, keys, where):
    if type(value) is not dict or set(value) != set(keys):
        raise ValueError(f"{where} fields differ from the schema")


def name(value):
    if type(value) is not str or NAME.fullmatch(value) is None:
        raise ValueError("invalid bounded identifier")
    return value


def bounded_list(value, maximum, where, minimum=0):
    if type(value) is not list or not minimum <= len(value) <= maximum:
        raise ValueError(f"{where} length outside bounds")
    return value


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def digest(value):
    return sha256(canonical_bytes(value)).hexdigest()


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def read_json(payload):
    """Bound bytes before parsing; reject duplicate fields and non-JSON numbers."""
    if type(payload) not in (bytes, str):
        raise ValueError("JSON input must be bytes or string")
    if len(payload) > MAX_BYTES:
        raise ValueError("serialized object exceeds byte bound")
    if isinstance(payload, str):
        if len(payload.encode("utf-8")) > MAX_BYTES:
            raise ValueError("serialized object exceeds byte bound")
    try:
        return json.loads(payload, object_pairs_hook=_unique_object,
                          parse_constant=lambda _: (_ for _ in ()).throw(
                              ValueError("nonfinite JSON number")))
    except (UnicodeDecodeError, RecursionError, json.JSONDecodeError) as error:
        raise ValueError("invalid bounded JSON") from error


def _wire(value, before):
    if type(value) is not int or not 0 <= value < before:
        raise ValueError("wire must refer to an earlier node")
    return value


def validate_program(document):
    exact_keys(document, ("schema", "field", "nodes", "assertions", "outputs"), "program")
    if document["schema"] != PROGRAM_SCHEMA or document["field"] != P or type(document["field"]) is not int:
        raise ValueError("unsupported program schema or field")
    nodes = bounded_list(document["nodes"], MAX_NODES, "nodes", 1)
    inputs = set()
    for index, node in enumerate(nodes):
        if type(node) is not dict or type(node.get("op")) is not str:
            raise ValueError("invalid node")
        op = node["op"]
        if op == "input":
            exact_keys(node, ("op", "name", "visibility"), "input")
            key = name(node["name"])
            if key in inputs or node["visibility"] not in ("public", "private"):
                raise ValueError("duplicate input or invalid input visibility")
            inputs.add(key)
            if len(inputs) > MAX_INPUTS:
                raise ValueError("too many inputs")
        elif op == "constant":
            exact_keys(node, ("op", "value"), "constant")
            canonical(node["value"])
        elif op in ("add", "sub", "mul"):
            exact_keys(node, ("op", "left", "right"), "binary node")
            _wire(node["left"], index)
            _wire(node["right"], index)
        else:
            raise ValueError("unsupported operation")
    for assertion in bounded_list(document["assertions"], MAX_ASSERTIONS, "assertions"):
        exact_keys(assertion, ("left", "right"), "assertion")
        _wire(assertion["left"], len(nodes))
        _wire(assertion["right"], len(nodes))
    outputs = set()
    for output in bounded_list(document["outputs"], MAX_OUTPUTS, "outputs", 1):
        exact_keys(output, ("name", "wire"), "output")
        key = name(output["name"])
        if key in outputs:
            raise ValueError("duplicate output name")
        outputs.add(key)
        _wire(output["wire"], len(nodes))
    encoded = canonical_bytes(document)
    if len(encoded) > MAX_BYTES:
        raise ValueError("serialized program exceeds byte bound")
    return encoded


class Builder:
    """Small host API. Loops unroll and select constrains a Boolean selector."""

    def __init__(self):
        self.nodes = []
        self.assertions = []
        self.outputs = []
        self._shared = {}
        self._inputs = set()

    def _append(self, node):
        if len(self.nodes) >= MAX_NODES:
            raise ValueError("node bound exceeded")
        self.nodes.append(node)
        return len(self.nodes) - 1

    def input(self, key, visibility="private"):
        name(key)
        if key in self._inputs or visibility not in ("private", "public") or len(self._inputs) >= MAX_INPUTS:
            raise ValueError("invalid or duplicate bounded input")
        self._inputs.add(key)
        return self._append({"op": "input", "name": key, "visibility": visibility})

    def constant(self, value):
        value = canonical(value)
        key = ("constant", value)
        if key not in self._shared:
            self._shared[key] = self._append({"op": "constant", "value": value})
        return self._shared[key]

    def binary(self, op, left, right):
        if op not in ("add", "sub", "mul"):
            raise ValueError("unknown binary operation")
        left, right = _wire(left, len(self.nodes)), _wire(right, len(self.nodes))
        key = (op, left, right)
        if key not in self._shared:
            self._shared[key] = self._append({"op": op, "left": left, "right": right})
        return self._shared[key]

    def add(self, left, right):
        return self.binary("add", left, right)

    def sub(self, left, right):
        return self.binary("sub", left, right)

    def mul(self, left, right):
        return self.binary("mul", left, right)

    def assert_equal(self, left, right):
        if len(self.assertions) >= MAX_ASSERTIONS:
            raise ValueError("assertion bound exceeded")
        self.assertions.append({"left": _wire(left, len(self.nodes)),
                                "right": _wire(right, len(self.nodes))})

    def assert_boolean(self, bit):
        zero, one = self.constant(0), self.constant(1)
        self.assert_equal(self.mul(bit, self.sub(bit, one)), zero)

    def select(self, bit, when_true, when_false):
        self.assert_boolean(bit)
        return self.add(when_false, self.mul(bit, self.sub(when_true, when_false)))

    def output(self, key, wire):
        name(key)
        if len(self.outputs) >= MAX_OUTPUTS or any(value["name"] == key for value in self.outputs):
            raise ValueError("invalid output")
        self.outputs.append({"name": key, "wire": _wire(wire, len(self.nodes))})

    def program(self):
        result = {"schema": PROGRAM_SCHEMA, "field": P, "nodes": self.nodes,
                  "assertions": self.assertions, "outputs": self.outputs}
        return read_json(validate_program(result))


def sparse(*entries):
    merged = {}
    for index, coefficient in entries:
        merged[index] = (merged.get(index, 0) + coefficient) % P
    return tuple((index, value) for index, value in sorted(merged.items()) if value)


def dot(row, z):
    return sum(value * z[index] for index, value in row) % P


@dataclass(frozen=True)
class Shape:
    program_bytes: bytes
    rows: tuple
    inputs: tuple
    public_slots: tuple
    outputs: tuple
    variables: int
    shape_digest: str

    @property
    def program(self):
        return read_json(self.program_bytes)


def compile_program(document):
    if isinstance(document, (bytes, str)):
        document = read_json(document)
    encoded = validate_program(document)
    rows, inputs, public_slots, outputs = [], [], [], []
    for index, node in enumerate(document["nodes"]):
        out, op = index + 1, node["op"]
        if op == "input":
            inputs.append((node["name"], node["visibility"], out))
            if node["visibility"] == "public":
                public_slots.append(("input:" + node["name"], out))
        elif op == "constant":
            rows.append((sparse((out, 1), (0, -node["value"])), sparse((0, 1)), ()))
        elif op == "mul":
            rows.append((sparse((node["left"] + 1, 1)), sparse((node["right"] + 1, 1)), sparse((out, 1))))
        else:
            right_sign = 1 if op == "add" else -1
            rows.append((sparse((node["left"] + 1, 1), (node["right"] + 1, right_sign), (out, -1)),
                         sparse((0, 1)), ()))
    for assertion in document["assertions"]:
        rows.append((sparse((assertion["left"] + 1, 1), (assertion["right"] + 1, -1)), sparse((0, 1)), ()))
    for output in document["outputs"]:
        outputs.append((output["name"], output["wire"] + 1))
        public_slots.append(("output:" + output["name"], output["wire"] + 1))
    payload = {"lowering": LOWERING, "field": P, "program_digest": sha256(encoded).hexdigest(),
               "variables": len(document["nodes"]) + 1, "rows": rows,
               "inputs": inputs, "public_slots": public_slots, "outputs": outputs}
    return Shape(encoded, tuple(rows), tuple(inputs), tuple(public_slots), tuple(outputs),
                 payload["variables"], digest(payload))


def plan(document):
    """Pure public compilation. No witness, challenge, or assignment argument."""
    shape = compile_program(document)
    nodes = shape.program["nodes"]
    return {"schema": PLAN_SCHEMA, "lowering": LOWERING, "field": P,
            "program_digest": sha256(shape.program_bytes).hexdigest(), "shape_digest": shape.shape_digest,
            "node_count": len(nodes), "variables_including_u": shape.variables,
            "constraints": len(shape.rows), "matrix_nonzeros": sum(len(v) for row in shape.rows for v in row),
            "public_inputs": sum(role == "public" for _, role, _ in shape.inputs),
            "private_inputs": sum(role == "private" for _, role, _ in shape.inputs),
            "outputs": len(shape.outputs),
            "operations": {op: sum(n["op"] == op for n in nodes) for op in ("input", "constant", "add", "sub", "mul")},
            "cost_unit": "sparse R1CS rows; no Boolean gate or cryptographic verifier measurement"}


@dataclass(frozen=True)
class Instance:
    shape_digest: str
    u: int
    z: tuple
    error: tuple
    public: tuple

    def document(self):
        return {"schema": INSTANCE_SCHEMA, "shape_digest": self.shape_digest, "u": self.u,
                "z": list(self.z), "error": list(self.error), "public": dict(self.public)}


def _instance(shape, z, error, u):
    return Instance(shape.shape_digest, u, tuple(z), tuple(error),
                    tuple((key, z[index]) for key, index in shape.public_slots))


def parse_instance(shape, document):
    if isinstance(document, (bytes, str)):
        document = read_json(document)
    exact_keys(document, ("schema", "shape_digest", "u", "z", "error", "public"), "instance")
    if document["schema"] != INSTANCE_SCHEMA or document["shape_digest"] != shape.shape_digest:
        raise ValueError("instance schema or complete shape differs")
    z = bounded_list(document["z"], MAX_NODES + 1, "witness")
    error = bounded_list(document["error"], MAX_NODES + MAX_ASSERTIONS, "error vector")
    if len(z) != shape.variables or len(error) != len(shape.rows):
        raise ValueError("instance dimensions differ")
    exact_keys(document["public"], (key for key, _ in shape.public_slots), "public assignment")
    u = canonical(document["u"])
    z, error = tuple(map(canonical, z)), tuple(map(canonical, error))
    public = tuple((key, canonical(document["public"][key])) for key, _ in shape.public_slots)
    result = Instance(shape.shape_digest, u, z, error, public)
    if z[0] != u or any(dict(public)[key] != z[index] for key, index in shape.public_slots):
        raise ValueError("homogenizing coordinate or public bindings differ")
    if len(canonical_bytes(document)) > MAX_BYTES:
        raise ValueError("instance exceeds byte bound")
    return result


def _validated(shape, instance):
    if not isinstance(instance, Instance):
        raise ValueError("expected native Instance")
    return parse_instance(shape, instance.document())


def residual(shape, instance):
    instance = _validated(shape, instance)
    return tuple((dot(a, instance.z) * dot(b, instance.z) - instance.u * dot(c, instance.z) - error) % P
                 for (a, b, c), error in zip(shape.rows, instance.error))


def verify_relaxed(shape, instance):
    try:
        return all(value == 0 for value in residual(shape, instance))
    except (ValueError, TypeError, KeyError):
        return False


def _assignment(shape, public_inputs, private_inputs):
    exact_keys(public_inputs, (key for key, role, _ in shape.inputs if role == "public"), "public inputs")
    exact_keys(private_inputs, (key for key, role, _ in shape.inputs if role == "private"), "private inputs")
    return {key: canonical(value) for key, value in (public_inputs | private_inputs).items()}


def execute(shape, public_inputs, private_inputs):
    assignment = _assignment(shape, public_inputs, private_inputs)
    z = [1]
    for node in shape.program["nodes"]:
        op = node["op"]
        if op == "input":
            value = assignment[node["name"]]
        elif op == "constant":
            value = node["value"]
        else:
            left, right = z[node["left"] + 1], z[node["right"] + 1]
            value = left + right if op == "add" else left - right if op == "sub" else left * right
        z.append(value % P)
    instance = _instance(shape, z, [0] * len(shape.rows), 1)
    if not verify_relaxed(shape, instance):
        raise ValueError("execution violates an asserted relation")
    return instance


def output_values(shape, instance):
    instance = _validated(shape, instance)
    return {key: instance.z[index] for key, index in shape.outputs}


def verify_execution(shape, instance, expected_public_inputs, expected_outputs):
    """Ordinary satisfaction plus externally supplied statement bindings."""
    try:
        instance = _validated(shape, instance)
        exact_keys(expected_public_inputs, (key for key, role, _ in shape.inputs if role == "public"), "expected public inputs")
        exact_keys(expected_outputs, (key for key, _ in shape.outputs), "expected outputs")
        expected = {"input:" + key: canonical(value) for key, value in expected_public_inputs.items()}
        expected.update({"output:" + key: canonical(value) for key, value in expected_outputs.items()})
        return (instance.u == 1 and all(value == 0 for value in instance.error)
                and dict(instance.public) == expected and verify_relaxed(shape, instance))
    except (ValueError, TypeError, KeyError):
        return False


def cross_term(shape, left, right):
    left, right = _validated(shape, left), _validated(shape, right)
    return tuple((dot(a, left.z) * dot(b, right.z) + dot(a, right.z) * dot(b, left.z)
                  - left.u * dot(c, right.z) - right.u * dot(c, left.z)) % P
                 for a, b, c in shape.rows)


def fold(shape, left, right, alpha):
    """Exact algebra only. Caller provides alpha; no transcript derives it here."""
    alpha = canonical(alpha)
    if not verify_relaxed(shape, left) or not verify_relaxed(shape, right):
        raise ValueError("fold inputs must satisfy the same complete relaxed shape")
    term = cross_term(shape, left, right)
    u = (left.u + alpha * right.u) % P
    z = tuple((a + alpha * b) % P for a, b in zip(left.z, right.z))
    error = tuple((a + alpha * t + alpha * alpha * b) % P
                  for a, t, b in zip(left.error, term, right.error))
    result = _instance(shape, z, error, u)
    if not verify_relaxed(shape, result):
        raise ArithmeticError("internal fold identity failed")
    return result, term


def verify_fold(shape, left, right, alpha, folded, term, expected_left_public, expected_right_public):
    """Check native fold identity with separately supplied public bindings.

    Expected child public vectors must come from the caller's authenticated
    statements or prior verified history. This API checks the vectors and
    their weighted combination; it does not authenticate their source.
    """
    try:
        left, right = _validated(shape, left), _validated(shape, right)
        folded = _validated(shape, folded)
        exact_keys(expected_left_public, (key for key, _ in shape.public_slots), "expected left public vector")
        exact_keys(expected_right_public, (key for key, _ in shape.public_slots), "expected right public vector")
        expected_left_public = {key: canonical(value) for key, value in expected_left_public.items()}
        expected_right_public = {key: canonical(value) for key, value in expected_right_public.items()}
        if dict(left.public) != expected_left_public or dict(right.public) != expected_right_public:
            return False
        if type(term) not in (tuple, list) or len(term) != len(shape.rows):
            return False
        term = tuple(map(canonical, term))
        expected, expected_term = fold(shape, left, right, alpha)
        folded_public = {key: (expected_left_public[key] + alpha * expected_right_public[key]) % P
                         for key, _ in shape.public_slots}
        return folded == expected and term == expected_term and dict(folded.public) == folded_public
    except (ValueError, TypeError, KeyError):
        return False


def fold_sequence(shape, instances, challenges):
    """Algebraically accumulate same-shape instances; no state continuity claim."""
    if type(instances) not in (list, tuple) or not 1 <= len(instances) <= MAX_CHAIN:
        raise ValueError("instance sequence outside bounds")
    if type(challenges) not in (list, tuple) or len(challenges) != len(instances) - 1:
        raise ValueError("one independent fold challenge per additional instance")
    current = instances[0]
    if not verify_relaxed(shape, current):
        raise ValueError("invalid initial instance")
    terms = []
    for instance, alpha in zip(instances[1:], challenges):
        current, term = fold(shape, current, instance, alpha)
        terms.append(term)
    return current, tuple(terms)


def verify_chain(shape, instances, public_inputs, expected_outputs, links):
    """Check every ordinary step and every declared public output/input link.

    The caller supplies the expected statement for each step. A later proof
    backend must authenticate these checks and link its fold transcript.
    """
    try:
        if type(instances) not in (tuple, list) or not 1 <= len(instances) <= MAX_CHAIN:
            return False
        if type(public_inputs) not in (tuple, list) or type(expected_outputs) not in (tuple, list):
            return False
        if len(instances) != len(public_inputs) or len(instances) != len(expected_outputs):
            return False
        if type(links) not in (tuple, list) or not 1 <= len(links) <= MAX_OUTPUTS:
            return False
        input_names = {key for key, role, _ in shape.inputs if role == "public"}
        output_names = {key for key, _ in shape.outputs}
        for link in links:
            if type(link) not in (tuple, list) or len(link) != 2 or link[0] not in output_names or link[1] not in input_names:
                return False
        if not all(verify_execution(shape, instance, public, expected)
                   for instance, public, expected in zip(instances, public_inputs, expected_outputs)):
            return False
        return all(expected_outputs[index][out_name] == public_inputs[index + 1][in_name]
                   for index in range(len(instances) - 1) for out_name, in_name in links)
    except (ValueError, TypeError, KeyError):
        return False


def hecke_trace(builder, operators, schedule, coefficients, trace):
    """Constrain v[j+2] = A[s[j]] v[j+1] - b[j] v[j].

    All coefficients and operator entries are public program constants.
    Each supplied state coordinate is an existing node. This builtin emits
    ordinary constraints, without an opaque execution hint.
    """
    if not isinstance(builder, Builder):
        raise ValueError("expected Builder")
    if type(operators) not in (list, tuple) or not 1 <= len(operators) <= 32:
        raise ValueError("operator count outside bounds")
    if type(operators[0]) not in (list, tuple):
        raise ValueError("invalid operator matrix")
    dimension = len(operators[0])
    if not 1 <= dimension <= 16:
        raise ValueError("builtin dimension outside bounds")
    for matrix in operators:
        if type(matrix) not in (list, tuple) or len(matrix) != dimension:
            raise ValueError("operator dimensions differ")
        for row in matrix:
            if type(row) not in (list, tuple) or len(row) != dimension:
                raise ValueError("operator dimensions differ")
            for entry in row:
                canonical(entry)
    if type(schedule) not in (list, tuple) or not 1 <= len(schedule) <= 128:
        raise ValueError("schedule outside bounds")
    if type(coefficients) not in (list, tuple) or len(coefficients) != len(schedule):
        raise ValueError("coefficient count differs")
    if type(trace) not in (list, tuple) or len(trace) != len(schedule) + 2:
        raise ValueError("trace length differs")
    for row in trace:
        if type(row) not in (list, tuple) or len(row) != dimension:
            raise ValueError("trace dimension differs")
        for wire in row:
            _wire(wire, len(builder.nodes))
    for selected, coefficient in zip(schedule, coefficients):
        if type(selected) is not int or not 0 <= selected < len(operators):
            raise ValueError("invalid public operator index")
        canonical(coefficient)
    zero = builder.constant(0)
    for step, selected in enumerate(schedule):
        for coordinate, row in enumerate(operators[selected]):
            terms = [builder.mul(builder.constant(value), trace[step + 1][i])
                     for i, value in enumerate(row) if value]
            total = zero
            for term in terms:
                total = builder.add(total, term)
            past = builder.mul(builder.constant(coefficients[step]), trace[step][coordinate])
            builder.assert_equal(trace[step + 2][coordinate], builder.sub(total, past))
    return trace[-1]
