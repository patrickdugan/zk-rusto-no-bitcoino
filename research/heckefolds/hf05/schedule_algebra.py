"""Algebra and public tree shapes for the HF-05 schedule audit.

The field oracle is frozen HF-04 integer arithmetic.  This module uses a
recursive prefix traversal and reverse Horner evaluation, independently of the
Rust circuit's forward power loop.  Its operation counts describe extension
arithmetic structure; the Rust Counter supplies Boolean gate costs.
"""

from research.heckefolds.hf04 import reference as f


# Unique rank-five reconstruction from the 64 published HF-04 boundary stages.
# These include the frozen gadgets' fresh output copies.  They predict HF-05's
# unchanged boundary lowering; actual stage ledgers must check that prediction.
BOUNDARY_GADGET_COSTS = {
    "add": {"nonfree": 579, "free": 1824},
    "sub": {"nonfree": 570, "free": 2010},
    "mul": {"nonfree": 55325, "free": 116504},
    "neg": {"nonfree": 567, "free": 1434},
    "complement": {"nonfree": 566, "free": 1433},
}


def boundary_gate_delta(n):
    """HF-04-derived prediction: equality boundary cost minus sparse cost."""
    if type(n) is not int or n < 1:
        raise ValueError("positive transition count required")
    bits, hamming = (n + 1).bit_length(), (n + 1).bit_count()
    return {"nonfree": 54731*bits + 580*hamming + 55911,
            "free": 114287*bits + 1825*hamming + 117567}


def boundary_gate_costs(n, d):
    """Predict both complete boundary stages using the frozen gadget ledger."""
    shape = boundary_tree_profile(n, d)
    bits, hamming = shape["time_bits"], (n + 1).bit_count()
    coordinate = shape["coordinate_interpolation_nodes"]
    multiplicities = {
        "sparse": {"add": coordinate + 2*bits - hamming,
                   "sub": coordinate + 2, "mul": coordinate + 2*bits - 1,
                   "neg": 2*bits - hamming - 2, "complement": 0},
        "equality": {"add": coordinate + 2, "sub": coordinate,
                     "mul": coordinate + 3*bits, "neg": 0,
                     "complement": 3*bits - hamming - 1},
    }
    return {mode: {kind: sum(count * BOUNDARY_GADGET_COSTS[name][kind]
                            for name, count in operations.items())
                   for kind in ("nonfree", "free")}
            for mode, operations in multiplicities.items()}


def prefix_basis(point, needed):
    """Return chi_0 through chi_(needed-1), with MSB-first point coordinates."""
    bits = len(point)
    if type(needed) is not int or not 1 <= needed <= 1 << bits:
        raise ValueError("needed prefix must lie inside the Boolean cube")
    complements = [f.sub(f.ONE, z) for z in point]
    result = []

    def visit(depth, first, weight):
        if first >= needed:
            return
        if depth == bits:
            result.append(weight)
            return
        half = 1 << (bits - depth - 1)
        visit(depth + 1, first, f.mul(weight, complements[depth]))
        if first + half < needed:
            visit(depth + 1, first + half, f.mul(weight, point[depth]))

    visit(0, 0, f.ONE)
    assert len(result) == needed
    return result


def tensor_mle_horner(data):
    """Evaluate the residual through prefix weights and reverse Horner sums."""
    bits = data["T"].bit_length() - 1
    time, coordinate = data["point"][:bits], data["point"][bits:]
    weights = prefix_basis(time, data["n"] + 2)
    common = f.ZERO
    by_operator = [f.ZERO] * len(data["adjoints"])
    for r in range(data["n"], 0, -1):
        pair = f.add(weights[r + 1], f.scale(weights[r - 1], data["b"][r - 1]))
        common = f.add(f.mul(data["rho"], common), pair)
        by_operator = [f.mul(data["rho"], value) for value in by_operator]
        k = data["schedule"][r - 1]
        by_operator[k] = f.add(by_operator[k], weights[r])
    positive = f.mul(common, f.mle(data["projection"], coordinate))
    negative = f.total(f.mul(weight, f.mle(adjoint, coordinate))
                       for weight, adjoint in zip(by_operator, data["adjoints"]))
    return f.sub(positive, negative)


def sparse_time_mle(rows, point):
    """Evaluate explicit public row support, returning a structural trace.

    A supplied row stays live when its numerical value is zero.  The trace only
    contains public row positions and the public number of point coordinates.
    """
    width = 1 << len(point)
    if any(type(row) is not int or not 0 <= row < width for row in rows):
        raise ValueError("row outside Boolean cube")
    trace = []

    def visit(depth, first, size, support):
        if not support:
            return f.ZERO
        if size == 1:
            return support[first]
        middle = first + size // 2
        left_rows = {row: value for row, value in support.items() if row < middle}
        right_rows = {row: value for row, value in support.items() if row >= middle}
        trace.append((depth, first, bool(left_rows), bool(right_rows)))
        left = visit(depth + 1, first, size // 2, left_rows)
        right = visit(depth + 1, middle, size // 2, right_rows)
        return f.add(left, f.mul(f.sub(right, left), point[depth]))

    return visit(0, 0, width, rows), tuple(trace)


def sparse_boundary_mle(data):
    bits = data["T"].bit_length() - 1
    time, coordinate = data["point"][:bits], data["point"][bits:]
    d = data["d"]
    rows = {row: f.mle(data["boundary"][block*d:(block+1)*d], coordinate)
            for block, row in enumerate((0, 1, data["n"] + 1))}
    return sparse_time_mle(rows, time)[0]


def boundary_tree_profile(n, d):
    """Public interpolation structure before Boolean gadget lowering."""
    if type(n) is not int or n < 1 or type(d) is not int or d < 1 or d & (d - 1):
        raise ValueError("positive transition count and power-of-two dimension required")
    bits = (n + 1).bit_length()
    # Nonzero placeholders keep support visible while the shape is recorded.
    rows = {row: f.ONE for row in (0, 1, n + 1)}
    _, trace = sparse_time_mle(rows, [f.ZERO] * bits)
    return {
        "time_bits": bits,
        "time_interpolation_nodes": len(trace),
        "binary_nodes": sum(left and right for _, _, left, right in trace),
        "left_only_nodes": sum(left and not right for _, _, left, right in trace),
        "right_only_nodes": sum(right and not left for _, _, left, right in trace),
        "coordinate_interpolation_nodes": 3 * (d - 1),
        "equality_dynamic_products": 3 * bits,
        "equality_complements": 3 * bits - (n + 1).bit_count() - 1,
    }


def prefix_tree_profile(n):
    """Count live weights at each level, excluding the root's unit products."""
    if type(n) is not int or n < 1:
        raise ValueError("positive transition count required")
    needed = n + 2
    bits = (n + 1).bit_length()
    live = [(needed + (1 << remaining) - 1) // (1 << remaining)
            for remaining in reversed(range(bits))]
    return {"time_bits": bits, "needed": needed, "live_weights_by_level": live,
            "products_after_unit_folding": sum(live[1:])}
