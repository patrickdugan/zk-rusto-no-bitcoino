"""Independent integer oracle for HF-04 component circuits.

Extension elements are triples in F_p[u]/(u^3 - 2).  The implementation uses
Python arbitrary-precision integers, without the Rust circuit gadget schedules.
It emits the exact HF-03 linear-form and upstream WHIR Claims encodings.
"""

from hashlib import sha256
import struct


P = 18446744069414584321
ZERO = (0, 0, 0)
ONE = (1, 0, 0)
SCHEMA = "heckefolds.hf04.circuit-request.v1"


def canonical(value):
    if type(value) is not int or not 0 <= value < P:
        raise ValueError("base-field limb must be an integer in [0,p)")
    return value


def ext(value):
    if not isinstance(value, (list, tuple)) or len(value) != 3:
        raise ValueError("extension element requires three canonical limbs")
    return tuple(canonical(limb) for limb in value)


def add(a, b):
    return tuple((x + y) % P for x, y in zip(a, b))


def sub(a, b):
    return tuple((x - y) % P for x, y in zip(a, b))


def mul(a, b):
    coefficients = [0] * 5
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            coefficients[i + j] += x * y
    coefficients[0] += 2 * coefficients[3]
    coefficients[1] += 2 * coefficients[4]
    return tuple(value % P for value in coefficients[:3])


def scale(a, b):
    return tuple(x * b % P for x in a)


def total(values):
    result = ZERO
    for value in values:
        result = add(result, value)
    return result


def mle(vector, point):
    if len(vector) != 1 << len(point):
        raise ValueError("point length and Boolean cube size disagree")
    work = list(vector)
    for z in reversed(point):
        work = [add(left, mul(z, sub(right, left)))
                for left, right in zip(work[::2], work[1::2])]
    return work[0]


def equality_at(index, point):
    if not 0 <= index < 1 << len(point):
        raise ValueError("Boolean index outside cube")
    result = ONE
    for bit, z in zip(range(len(point) - 1, -1, -1), point):
        result = mul(result, z if index >> bit & 1 else sub(ONE, z))
    return result


def parse(statement, challenges):
    operators = tuple(tuple(tuple(canonical(int(x)) for x in row) for row in matrix)
                      for matrix in statement["operators"])
    if not operators:
        raise ValueError("operator list is empty")
    d = len(operators[0])
    if not 1 <= d <= 64 or d & (d - 1):
        raise ValueError("dimension must be a power of two in [1,64]")
    if any(len(matrix) != d or any(len(row) != d for row in matrix) for matrix in operators):
        raise ValueError("operators must be square matrices with a common dimension")
    schedule = tuple(statement["schedule"])
    n = len(schedule)
    if not 1 <= n <= 4096 or any(type(i) is not int or not 0 <= i < len(operators) for i in schedule):
        raise ValueError("invalid bounded schedule")
    b = tuple(canonical(int(x)) for x in statement["b"])
    if len(b) != n:
        raise ValueError("b must match the schedule length")
    endpoints = tuple(tuple(canonical(int(x)) for x in statement[key])
                      for key in ("initial0", "initial1", "terminal"))
    if any(len(vector) != d for vector in endpoints):
        raise ValueError("endpoint dimensions disagree")
    T = 1 << (n + 1).bit_length()
    N = T * d
    rho = ext(challenges["rho"])
    projection = tuple(map(ext, challenges["projection"]))
    boundary = tuple(map(ext, challenges["boundary"]))
    point = tuple(map(ext, challenges["point"]))
    if len(projection) != d or len(boundary) != 3 * d or len(point) != N.bit_length() - 1:
        raise ValueError("challenge dimensions disagree")
    active = sorted(set(schedule))
    remap = {index: slot for slot, index in enumerate(active)}
    adjoints = tuple(tuple(total(scale(projection[j], operators[index][j][i])
                                 for j in range(d)) for i in range(d)) for index in active)
    return {"d": d, "n": n, "T": T, "N": N, "rho": rho,
            "operators": operators, "schedule": tuple(remap[i] for i in schedule),
            "b": b, "projection": projection, "boundary": boundary, "point": point,
            "adjoints": adjoints, "endpoints": endpoints}


def dense_forms(data):
    d, n, N = data["d"], data["n"], data["N"]
    residual, boundary = [ZERO] * N, [ZERO] * N
    power = ONE
    for r in range(1, n + 1):
        for j in range(d):
            residual[(r + 1) * d + j] = add(residual[(r + 1) * d + j],
                                                  mul(power, data["projection"][j]))
            residual[(r - 1) * d + j] = add(residual[(r - 1) * d + j],
                                                  scale(mul(power, data["projection"][j]), data["b"][r - 1]))
            residual[r * d + j] = sub(residual[r * d + j],
                                             mul(power, data["adjoints"][data["schedule"][r - 1]][j]))
        power = mul(power, data["rho"])
    for block, row in enumerate((0, 1, n + 1)):
        boundary[row * d:(row + 1) * d] = data["boundary"][block * d:(block + 1) * d]
    return residual, boundary


def structured_mles(data):
    time_bits = data["T"].bit_length() - 1
    x, y = data["point"][:time_bits], data["point"][time_bits:]
    temporal = [ZERO] * len(data["adjoints"])
    common, power = ZERO, ONE
    for r in range(1, data["n"] + 1):
        common = add(common, mul(power, add(equality_at(r + 1, x),
                                             scale(equality_at(r - 1, x), data["b"][r - 1]))))
        index = data["schedule"][r - 1]
        temporal[index] = add(temporal[index], mul(power, equality_at(r, x)))
        power = mul(power, data["rho"])
    residual = sub(mul(common, mle(data["projection"], y)),
                   total(mul(weight, mle(adjoint, y))
                         for weight, adjoint in zip(temporal, data["adjoints"])))
    d = data["d"]
    boundary = total(mul(equality_at(row, x), mle(data["boundary"][block*d:(block+1)*d], y))
                     for block, row in enumerate((0, 1, data["n"] + 1)))
    return residual, boundary


def u64(value):
    return struct.pack("<Q", value)


def encode_ext(value):
    return b"".join(u64(limb) for limb in ext(value))


def encode_vector(values):
    return u64(len(values)) + b"".join(map(encode_ext, values))


def encode_tag(tag):
    data = tag.encode("utf-8")
    return u64(len(data)) + data


def claims(data, dense=None):
    if dense is None:
        dense = dense_forms(data)
    d = data["d"]
    dense_encoded = [encode_tag("whir/covector") + encode_vector(vector) for vector in dense]
    residual = (encode_tag("heckefolds/hf03/residual-tensor/v1")
                + u64(data["N"]) + u64(d) + u64(data["n"])
                + encode_ext(data["rho"]) + encode_vector(data["projection"])
                + u64(len(data["adjoints"])) + b"".join(map(encode_vector, data["adjoints"]))
                + u64(data["n"]) + b"".join(map(u64, data["schedule"]))
                + u64(data["n"]) + b"".join(map(u64, data["b"])))
    boundary = (encode_tag("heckefolds/hf03/boundary-sparse/v1")
                + u64(data["N"]) + u64(d) + u64(data["n"] + 1)
                + b"".join(encode_vector(data["boundary"][block*d:(block+1)*d]) for block in range(3)))
    value = total(scale(data["boundary"][block*d+j], data["endpoints"][block][j])
                  for block in range(3) for j in range(d))

    def frame(forms):
        return (u64(2) + b"".join(u64(len(form)) + form for form in forms)
                + encode_vector((ZERO, value)))

    return {"dense": frame(dense_encoded), "structured": frame((residual, boundary))}, value


def evaluate(statement, challenges):
    data = parse(statement, challenges)
    dense = dense_forms(data)
    expected = tuple(mle(vector, data["point"]) for vector in dense)
    if expected != structured_mles(data):
        raise AssertionError("independent dense and tensor MLEs disagree")
    encoded, value = claims(data, dense)
    result = {"residual_mle": list(expected[0]), "boundary_mle": list(expected[1]),
              "boundary_value": list(value)}
    for mode, payload in encoded.items():
        result[f"{mode}_claims_bytes"] = len(payload)
        result[f"{mode}_claims_sha256"] = sha256(payload).hexdigest()
    return result, encoded, data
