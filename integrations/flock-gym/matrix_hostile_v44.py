#!/usr/bin/env python3
"""Exercise production V44 CLI rejection before physical circuit execution."""
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROGRAM_SHA = "0f2206c6b6a86360848d158052c1ff1d53a9cd3d8d9bfa9c5599b972bc51ea01"
MUL_SHA = "50d3d96ac630ad9b3aaf227c871db3ee83ae017de43232a2e0df79c0788868b0"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def audit(binary, program_path, multiplier_path):
    original = program_path.read_bytes()
    assert digest(original) == PROGRAM_SHA
    assert digest(multiplier_path.read_bytes()) == MUL_SHA
    program = json.loads(original)
    first_xor = next(i for i, row in enumerate(program["ops"]) if row[0] == 0)
    first_linear = next(i for i, row in enumerate(program["ops"]) if row[0] == 2)
    first_constant = next(i for i, row in enumerate(program["ops"]) if row[0] == 3)
    results = []
    with tempfile.TemporaryDirectory(prefix="pqgc-v44-hostile-") as tmp:
        root = Path(tmp)
        candidate = root / "program.json"
        fixture = root / "fixtures.json"
        fixture.write_text('{"schema":"fixture-boundary-sentinel"}')
        output = root / "out"

        def run(name, marker, data=None, primitive=None):
            if data is not None:
                candidate.write_bytes(data)
            command = [str(binary), "audit", "matrix", str(candidate),
                       str(primitive or multiplier_path), "-", str(fixture), str(output)]
            result = subprocess.run(command, capture_output=True, timeout=20)
            stderr = result.stderr.decode(errors="replace")
            assert result.returncode != 0, name
            assert marker in stderr, (name, stderr[-1200:])
            assert b"physical-audit" not in result.stdout, name
            results.append({"name": name, "exit": result.returncode,
                            "expectedFailureMarker": marker,
                            "rejectedBeforePhysicalExecution": True})

        # A known valid program and primitive must reach the fixture boundary.
        run("registered_program_reaches_fixture_boundary", "fixture-boundary-sentinel", original)

        def changed(name, marker, edit):
            value = copy.deepcopy(program)
            edit(value)
            run(name, marker, (json.dumps(value, separators=(",", ":")) + "\n").encode())

        run("truncated_json", "program encoding", original[:len(original) // 2])
        run("empty_program", "program encoding", b"")
        candidate.write_bytes(b"")
        with candidate.open("r+b") as stream:
            stream.truncate((64 << 20) + 1)
        run("program_file_byte_cap", "MAX_PROGRAM_BYTES")
        for name, key, value, marker in [
            ("wrong_schema", "schema", "other", "program schema/geometry"),
            ("wrong_input_width", "input_words", 94, "program schema/geometry"),
            ("wrong_target_mapping", "target_word", 91, "program schema/geometry"),
            ("extra_diagnostic", "diagnostic_words", [0], "program schema/geometry"),
            ("unknown_field", "extra", 1, "program encoding"),
            ("rhs_out_of_range", "rhs_word", 93 + len(program["ops"]), "program bounds"),
            ("operation_cap", "ops", [[3, 0, 0]] * 500001, "program bounds"),
            ("constant_pool_cap", "constants", ["0" * 32] * 129, "program bounds"),
            ("linear_map_cap", "linear_maps", [program["linear_maps"][0]] * 33, "program bounds"),
        ]:
            changed(name, marker, lambda p, k=key, v=value: p.__setitem__(k, v))
        changed("constant_encoding", "program constant encoding", lambda p: p["constants"].__setitem__(0, "g" * 32))
        changed("linear_name_duplicate", "linear map bounds", lambda p: p["linear_maps"][1].__setitem__("name", p["linear_maps"][0]["name"]))
        changed("linear_row_cap", "linear map bounds", lambda p: p["linear_maps"][1].__setitem__("rows", [[0, 1]] * 32769))
        changed("linear_output_width", "linear map bounds", lambda p: p["linear_maps"][1].__setitem__("outputs", [0] * 127))
        changed("linear_future_reference", "linear map topology", lambda p: p["linear_maps"][1]["rows"][0].__setitem__(0, 130))
        changed("linear_output_range", "linear map output", lambda p: p["linear_maps"][1]["outputs"].__setitem__(0, 130 + len(p["linear_maps"][1]["rows"])))
        changed("unknown_opcode", "program opcode/topology", lambda p: p["ops"][0].__setitem__(0, 4))
        changed("future_word_reference", "program opcode/topology", lambda p: p["ops"][first_xor].__setitem__(1, 93 + first_xor))
        changed("missing_linear_map", "program opcode/topology", lambda p: p["ops"][first_linear].__setitem__(1, len(p["linear_maps"])))
        changed("missing_constant", "program opcode/topology", lambda p: p["ops"][first_constant].__setitem__(1, len(p["constants"])))
        changed("dead_operation", "program dead word", lambda p: p["ops"].append([3, 0, 0]))

        def chain(p, count, opcode):
            previous = p["rhs_word"]
            for _ in range(count):
                p["ops"].append([opcode, 0, previous])
                previous = 92 + len(p["ops"])
            p["rhs_word"] = previous

        changed("word_fanout_cap", "program fanout bound", lambda p: chain(p, 32001, 0))
        changed("expanded_gate_cap", "expanded gate bound", lambda p: chain(p, 14000, 1))
        changed("wellformed_program_substitution", "registered matrix program digest", lambda p: p["ops"][first_xor].__setitem__(1, 0))

        bad_mul = root / "bad-multiplier.bristol"
        bad_mul.write_bytes(multiplier_path.read_bytes()[:-1])
        run("multiplier_source_substitution", "assertion `left == right` failed", original, bad_mul)

    return {
        "schema": "pqgc01b-matrix-production-parser-controls/v44",
        "passed": True,
        "positiveBoundaryControls": 1,
        "hostileCases": len(results) - 1,
        "programSha256": PROGRAM_SHA,
        "multiplierSha256": MUL_SHA,
        "runnerSourceSha256": digest((HERE / "pqgc01b_matrix_v44_garble.rs").read_bytes()),
        "harnessSourceSha256": digest(Path(__file__).read_bytes()),
        "binarySha256": digest(binary.read_bytes()),
        "rows": results,
        "scope": "Production CLI parser and source-binding rejection. Every case stops before physical gate evaluation. Registered program arithmetic and physical execution have separate receipts.",
    }


if __name__ == "__main__":
    assert len(sys.argv) == 4, "usage: matrix_hostile_v44.py RUNNER PROGRAM_JSON F128_BRISTOL"
    print(json.dumps(audit(*(Path(x).resolve() for x in sys.argv[1:])), indent=2))
