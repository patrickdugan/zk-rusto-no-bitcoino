#!/usr/bin/env python3
"""Check V44 native captures and print a receipt without captured field values."""
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
UPSTREAM = "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
LOCK = "c438341a0440e784945b6af486569641dd5113fb280eabb87d25af51d7ccddda"
PLAN_FILES = {
    "matrix_forward_dag.bin": (601592, "637fad2439ed52ce9309361d2de1d42be211829642fad8bb5dcb0a65b65314f6"),
    "matrix_balanced_dag.bin": (835872, "1b741f942170b0470dd9e0f5fad73d99f7ced0a946b130253b85b48a961830d8"),
    "matrix_rank_256.bin": (437312, "0b8ab4a7108e19b66013d204c1050de28f8ec42c797152e92e47c28aa8b73609"),
}
KINDS = [
    "honest", "target_low_bit", "partial_0_low_bit", "alpha_low_bit", "beta_low_bit",
    "skip_phi8_first", "skip_phi8_last", "alpha_zero", "beta_zero",
    "column_coordinates_zero_one", "row_coordinates_zero_one", "zero_partial_zero_target",
] + [f"ignored_packet_word_{i}" for i in range(83, 92)]
SOURCE_FILES = [
    "instrument_v44_reference.py", "native_matrix_v44.rs", "matrix_capture_v44.rs",
    "capture_native_v44_receipt.py", "instrument_v43_reference.py", "native_lincheck_v43.rs",
    "lincheck_capture_v43.rs", "dag_contract.rs", "rank_contract.rs",
    "matrix_dag_probe.mjs", "matrix_balanced_probe.mjs", "matrix_rank_probe.mjs",
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bounded(path, cap):
    with path.open("rb") as stream:
        data = stream.read(cap + 1)
    assert len(data) <= cap, f"file size {path.name}"
    return data


def unhex(value, words):
    assert isinstance(value, str) and re.fullmatch("[0-9a-f]{%d}" % (32 * words), value), "field encoding"
    return bytes.fromhex(value)


def fingerprint(data):
    return {"bytes": len(data), "sha256": sha(data)}


def capture(native, plans, receipts):
    old = json.loads((HERE / "native_v43_capture_receipt.json").read_text())
    captures = {}
    for name, expected in old["captures"].items():
        data = bounded(native / name, expected["bytes"])
        captures[name] = fingerprint(data)
        assert captures[name] == expected, f"V43 capture changed {name}"
    registered_plans = {}
    for name, (size, digest) in PLAN_FILES.items():
        data = bounded(plans / name, size)
        registered_plans[name] = fingerprint(data)
        assert (len(data), sha(data)) == (size, digest), f"public plan {name}"

    original = json.loads(bounded(native / "lincheck43.json", 65536))
    base = unhex(original["matrix_words"], 93)
    comb = unhex(original["matrix_comb_partial"], 64)
    rhs = unhex(original["matrix_rhs"], 1)
    nodes = unhex(original["node_points"], 64)
    assert base[-16:] == rhs and original["matrix_check"] is True
    raw = bounded(native / "matrix44-cases.json", 262144)
    cases = json.loads(raw)
    assert set(cases) == {"schema", "packet_words", "native_read_words", "ignored_packet_words", "native_calls", "cases"}
    assert cases["schema"] == "pqgc01b-native-matrix-cases/v44"
    assert (cases["packet_words"], cases["native_read_words"], cases["native_calls"]) == (93, 84, 27)
    assert cases["ignored_packet_words"] == list(range(83, 92))
    assert isinstance(cases["cases"], list) and [x["kind"] for x in cases["cases"]] == KINDS
    summaries = []
    for index, row in enumerate(cases["cases"]):
        assert set(row) == {"kind", "input_words", "comb_partial", "rhs", "target", "accept", "target_recomputed"}
        kind = row["kind"]
        packet = unhex(row["input_words"], 93)
        current_comb = unhex(row["comb_partial"], 64)
        current_rhs = unhex(row["rhs"], 1)
        target = unhex(row["target"], 1)
        assert type(row["accept"]) is bool and type(row["target_recomputed"]) is bool
        assert row["accept"] is (index not in range(1, 5))
        assert row["target_recomputed"] is (index in range(5, 11))
        assert packet[-16:] == target and row["accept"] is (current_rhs == target)
        expected = bytearray(base)
        if 1 <= index <= 4:
            word = [92, 19, 0, 1][index - 1]
            expected[16 * word] ^= 1
        elif index in (5, 6):
            expected[32:48] = nodes[:16] if index == 5 else nodes[-16:]
        elif index in (7, 8):
            expected[16 * (index - 7):16 * (index - 6)] = bytes(16)
        elif index == 9:
            expected[11 * 16:12 * 16] = bytes(16)
            expected[18 * 16:19 * 16] = (1).to_bytes(16, "little")
        elif index == 10:
            expected[3 * 16:4 * 16] = bytes(16)
            expected[10 * 16:11 * 16] = (1).to_bytes(16, "little")
        elif index == 11:
            expected[19 * 16:83 * 16] = bytes(64 * 16)
            expected[-16:] = bytes(16)
        elif index >= 12:
            expected[16 * (83 + index - 12)] ^= 1
        if row["target_recomputed"]:
            expected[-16:] = current_rhs
        assert packet == expected, f"packet mutation {kind}"
        if index == 0 or index >= 12:
            assert current_comb == comb and current_rhs == rhs, f"native invariance {kind}"
        summaries.append({
            "kind": kind, "input_sha256": sha(packet),
            "comb_partial_sha256": sha(current_comb), "rhs_sha256": sha(current_rhs),
            "target_sha256": sha(target), "accept": row["accept"],
            "target_recomputed": row["target_recomputed"],
        })

    certification_raw = bounded(native / "matrix44-certification.json", 4096)
    certificate = json.loads(certification_raw)
    expected = {
        "schema": "pqgc01b-native-matrix-certification/v44", "width": 16384,
        "forward_word_xors": 58810, "forward_symbolic_rows": 32768,
        "balanced_word_xors": 88095, "balanced_symbolic_columns": 32768,
        "rank_width": 256, "rank_basis": 19156, "rank_refs": 70946,
        "rank_symbolic_forms": 32768, "malformed_plan_controls": 9,
        "matrix_cases": 21, "native_calls": 27, "accepted_cases": 17,
        "rejected_cases": 4, "ignored_word_invariance_cases": 9,
        "ordinary_matrix_check_preserved": True,
    }
    timing_keys = ["forward_certificate_us", "dag_certificate_us", "rank_certificate_us"]
    assert set(certificate) == set(expected) | set(timing_keys)
    assert all(certificate[k] == v for k, v in expected.items())
    assert all(type(certificate[k]) is int and certificate[k] > 0 for k in timing_keys)
    assert (receipts / "native44.exit").read_text().strip() == "0"
    log = bounded(receipts / "native44.log", 2 * 1024 * 1024).decode().splitlines()
    for marker in [
        "PQGC_V44_MATRIX_DONE 21 27 32768 32768 32768 9 84 9",
        "PQGC_V43_NATIVE_DONE 1 8 64 11 1368 176 127 163 93 36 64 6 1 1",
    ]:
        assert log.count(marker) == 1, f"native marker {marker}"
    resource = json.loads(bounded(receipts / "native44-resource.json", 4096))
    assert resource["exit"] == 0 and resource["lock_unchanged"] is True and resource["lock_sha256"] == LOCK
    assert all(resource[key] > 0 for key in ("wall_seconds", "user_seconds", "maxrss_kib"))
    captures["matrix44-cases.json"] = fingerprint(raw)
    captures["matrix44-certification.json"] = fingerprint(certification_raw)
    return {
        "schema": "pqgc01b-native-matrix-capture/v44", "upstream_commit": UPSTREAM,
        "passed": True, "exit": 0, "v43_captures_byte_identical": True,
        "packet_words": 93, "native_read_words": 84, "ignored_packet_words": list(range(83, 92)),
        "registered_columns": 16384, "constant_pin": 11706,
        "matrix_nnz": [27251212, 17191286, 16384],
        "captures": captures, "plans": registered_plans, "certificate": certificate,
        "malformed_plan_controls": [
            "balanced_header", "balanced_reference_range", "balanced_trailing_byte", "balanced_wrong_symbolic_output",
            "rank_header", "rank_reference_range", "rank_trailing_byte", "rank_missing_basis_term",
            "forward_wrong_symbolic_output",
        ],
        "cases": summaries, "timing": resource,
        "sources": {name: sha((HERE / name).read_bytes()) for name in SOURCE_FILES},
        "scope": "Fixed full-count Phi8 matrix assertion with ordinary upstream CSC evaluation; 21 native packet cases and complete symbolic certificates for three public programs. Captured field values remain outside the source bundle.",
    }


if __name__ == "__main__":
    assert len(sys.argv) == 4, "usage: capture_native_v44_receipt.py NATIVE_DIR PLAN_DIR RECEIPT_DIR"
    print(json.dumps(capture(*(Path(x) for x in sys.argv[1:])), indent=2))
