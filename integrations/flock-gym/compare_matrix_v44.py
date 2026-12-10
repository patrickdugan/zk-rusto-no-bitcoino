#!/usr/bin/env python3
"""Audit native evidence, all expanded gates and actual V44 garbling receipts."""
import copy
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROGRAM = "0f2206c6b6a86360848d158052c1ff1d53a9cd3d8d9bfa9c5599b972bc51ea01"
PREFIX = "16f92736cc2e24b38e5f8eb77d1fe90f0d1821dc08d27b4c88bd03355efa0fcc"
MUL = "50d3d96ac630ad9b3aaf227c871db3ee83ae017de43232a2e0df79c0788868b0"
SHAPES = {"matrix": (11904, 129, 779978756, 21313252), "matrix-connected": (165952, 66123, 820816745, 26466199)}


def read(path):
    return json.loads(path.read_text())


def sha(data):
    return hashlib.sha256(data).hexdigest()


def normalized_native(record):
    value = copy.deepcopy(record)
    value.pop("timing")
    value["captures"].pop("matrix44-certification.json")
    for key in ("forward_certificate_us", "dag_certificate_us", "rank_certificate_us"):
        value["certificate"].pop(key)
    return value


def normalized_controls(record):
    value = copy.deepcopy(record)
    value["native"].pop("nativeCertificateSha256")
    return value


def bit(data, index):
    return data[index // 8] >> (index % 8) & 1


def fixture_rows(path, mode):
    assert path.stat().st_size < 4 * 1024 * 1024
    value = read(path)
    assert value["schema"] == "pqgc01b-matrix-fixtures/v44" and value["mode"] == mode
    ni, no, _, _ = SHAPES[mode]
    rows = value["rows"]
    for index, row in enumerate(rows):
        a, b = bytes.fromhex(row["input_hex"]), bytes.fromhex(row["output_hex"])
        assert row["trial"] == index and len(a) == (ni + 7) // 8 and len(b) == (no + 7) // 8
        assert sha(a) == row["input_sha256"] and sha(b) == row["expected_output_sha256"]
        assert no % 8 == 0 or b[-1] >> (no % 8) == 0
        if mode == "matrix-connected":
            assert bit(b, 65994) == bit(b, 0) & bit(b, 65993)
    return rows


def log_json(path, marker):
    return [json.loads(line[len(marker):]) for line in path.read_text().splitlines() if line.startswith(marker)]


def audit(directory, fixtures, mode, registered, count):
    report = read(directory / "physical-audit.json")
    ni, no, gates, ands = SHAPES[mode]
    rows = fixture_rows(fixtures, mode)
    assert len(rows) == count
    assert report["schema"] == "pqgc01b-matrix-physical-audit/v44" and report["mode"] == mode
    assert tuple(report[k] for k in ("inputs", "outputs", "gates", "ands")) == (ni, no, gates, ands)
    assert report["program_sha256"] == PROGRAM and report["f128_bristol_sha256"] == MUL
    assert report["prefix_pqgcpb_sha256"] == (PREFIX if mode == "matrix-connected" else None)
    assert report["expanded_pqgcpb_sha256"] == registered["expanded_pqgcpb_sha256"]
    assert report["expanded_pqgcpb_bytes"] == 24 + 4 * no + 12 * gates
    assert report["expanded_netlist_materialized"] is False
    assert report["physical_cases"] == count and report["physical_gate_checks"] == gates
    assert report["physical_output_bit_checks"] == count * no
    assert report["word_ops"] == 198839 and report["mul_calls"] == 31575
    assert (report["xor_words"], report["linear_calls"], report["constant_words"]) == (167204, 6, 54)
    assert report["fixture_sha256"] == sha(fixtures.read_bytes())
    assert report["parser_negative_cases"] >= 12
    assert log_json(directory / "run.log", "PQGC_V44_AUDIT_SUMMARY ") == [report]
    assert (directory / "run.exit").read_text().strip() == "0"
    assert read(directory / "run-resource.json")["lock_unchanged"] is True
    for observed, row in zip(report["rows"], rows, strict=True):
        for key in ("trial", "kind", "input_sha256", "expected_output_sha256"):
            assert observed[key] == row[key]
        out = bytes.fromhex(row["output_hex"])
        assert observed["matrix_equal"] is bool(bit(out, 65993 if mode == "matrix-connected" else 0))
        assert observed["combined_accept"] == (bool(bit(out, 65994)) if mode == "matrix-connected" else None)
    return report, rows


def garble(directory, fixtures, mode, registered):
    physical, rows = audit(directory, fixtures, mode, registered, 4)
    report = read(directory / (mode + ".json"))
    ni, no, gates, ands = SHAPES[mode]
    assert report["schema"] == "pqgc01b-matrix-garbling/v44" and report["mode"] == mode
    assert log_json(directory / "run.log", "PQGC_V44_GARBLE_SUMMARY ") == [report]
    assert tuple(report[k] for k in ("input_bits", "output_bits", "gates", "nonfree_gates")) == (ni, no, gates, ands)
    assert report["gsv_rev"] == "af374b4a5bb5a805ecaea749c61ff446986e8f10"
    assert report["trace05b_rev"] == "795666a6ab0912b876aad3ef35b7f9dc187574dc"
    assert report["gate_hasher"] == "AES-CCR" and report["label_bytes"] == 16
    for key in ("program_sha256", "f128_bristol_sha256", "prefix_pqgcpb_sha256", "fixture_sha256", "expanded_pqgcpb_sha256", "expanded_pqgcpb_bytes"):
        assert report[key] == physical[key]
    assert report["ciphertext_bytes"] == 16 * ands and report["trials"] == 4
    assert report["matrix_equality_bit"] == (65993 if mode == "matrix-connected" else 0)
    assert report["combined_accept_bit"] == (65994 if mode == "matrix-connected" else None)
    assert report["external_input_bits_added"] == (0 if mode == "matrix-connected" else ni)
    for key in ("single_gsv_session_per_trial", "shared_global_gate_index_across_children", "all_declared_ands_emitted", "all_label_slots_released", "public_matrix_plan_fixed"):
        assert report[key] is True
    for key in ("real_matrix_discharge_pending", "complete_verifier_garbled", "malicious_garbling_qualified", "label_acquisition_qualified", "pq_security_qualified", "production_ready", "expanded_netlist_materialized"):
        assert report[key] is False
    assert report["ring_assertion_discharge_pending"] is report["merged_verifier_pending"] is True
    assert len({x["ciphertext_sha256"] for x in report["rows"]}) == 4
    for i, (row, expected) in enumerate(zip(report["rows"], rows, strict=True)):
        for key in ("trial", "kind", "input_sha256", "expected_output_sha256"):
            assert row[key] == expected[key]
        assert (row["ciphertext_records"], row["ciphertext_bytes"]) == (ands, 16 * ands)
        assert (row["authenticated_input_wires"], row["authenticated_output_wires"]) == (ni, no)
        assert row["original_path_parity_checks"] == 4
        assert row["cross_session_input_rejected"] is (i > 0)
        assert row["seed_replay_and_three_ct_mutations_checked"] is (i == 0)
        for key in ("wrong_bit_rejected", "wrong_label_rejected", "wrong_index_rejected", "wrong_output_commitment_rejected"):
            assert row[key] is True
        for key in ("garble_liveness", "evaluate_liveness", "trace_liveness"):
            live = row[key]
            assert live["scheduled_gates"] == gates and live["scheduled_ands"] == ands
            assert live["live"] == live["skipped_ands"] == 0
            assert 0 < live["max_credit"] <= 65535 and 0 < live["peak_live"] <= live["max_slot"] + 1
        out = bytes.fromhex(expected["output_hex"])
        assert row["matrix_equal"] is bool(bit(out, 65993 if mode == "matrix-connected" else 0))
        assert row["upstream_accept"] == (bool(bit(out, 0)) if mode == "matrix-connected" else None)
        assert row["combined_accept"] == (bool(bit(out, 65994)) if mode == "matrix-connected" else None)
    return {"mode": mode, "passed": True, "gates": gates, "ands": ands, "ciphertext_bytes": 16 * ands,
            "expanded_pqgcpb_sha256": report["expanded_pqgcpb_sha256"], "trials": 4,
            "median_garble_ns": report["median_garble_ns"], "median_evaluate_ns": report["median_evaluate_ns"],
            "peak_process_rss_bytes": report["peak_process_rss_bytes"],
            "matrix_equal": [r["matrix_equal"] for r in report["rows"]],
            "combined_accept": [r["combined_accept"] for r in report["rows"]]}


def main(directory, fixtures):
    assert read(directory / "matrix-construction.json") == read(HERE / "matrix_program_v44_receipt.json")
    assert read(directory / "ledger.json") == read(HERE / "ledger_v44_receipt.json")
    assert read(directory / "source-audit.json") == read(HERE / "source_audit_v44_receipt.json")
    assert read(directory / "connected-matrix-controls.json") == read(HERE / "connected_matrix_controls_v44_receipt.json")
    hostile = read(directory / "matrix-hostile.json")
    expected_hostile = read(HERE / "matrix_hostile_v44_receipt.json")
    hostile.pop("binarySha256")
    expected_hostile.pop("binarySha256")
    assert hostile == expected_hostile
    native = read(directory / "native-capture.json")
    assert normalized_native(native) == normalized_native(read(HERE / "native_v44_capture_receipt.json"))
    controls = read(directory / "matrix-controls.json")
    assert normalized_controls(controls) == normalized_controls(read(HERE / "matrix_controls_v44_receipt.json"))
    assert controls["native"]["nativeCertificateSha256"] == native["captures"]["matrix44-certification.json"]["sha256"]
    assert native["timing"]["exit"] == 0 and native["timing"]["lock_unchanged"] is True
    replay = read(directory / "native-replay.json")
    assert replay == read(HERE / "native_v44_replay_receipt.json")
    for key in ("all", "standalone", "connected"):
        manifest = replay["fixtures"][key]
        raw = (fixtures / manifest["file"]).read_bytes()
        assert len(raw) == manifest["bytes"] and sha(raw) == manifest["sha256"]
    all_audit, all_rows = audit(directory / "matrix-all", fixtures / "matrix-all-fixtures.json", "matrix", read(HERE / "matrix_physical_v44_receipt.json"), 21)
    assert [r["input_sha256"] for r in all_rows] == [r["input_sha256"] for r in native["cases"]]
    arms = [garble(directory / mode, fixtures / (mode + "-fixtures.json"), mode, read(HERE / registered))
            for mode, registered in (("matrix", "matrix_garbling_v44_receipt.json"), ("matrix-connected", "connected_matrix_v44_receipt.json"))]
    assert arms[0]["matrix_equal"] == [True, False, False, True]
    assert arms[1]["matrix_equal"] == [True, True, False, False]
    assert arms[1]["combined_accept"] == [True, False, False, False]
    assert not list(directory.rglob("*.ct"))
    return {"schema": "pqgc01b-matrix-comparison/v44", "passed": True, "native_and_oracle_parity": True,
            "native_cases": 21, "all_case_physical_output_bits": all_audit["physical_output_bit_checks"],
            "all_case_expanded_gate_checks": all_audit["physical_gate_checks"], "arms": arms,
            "conditional_full_ledger_bytes": 1074101168, "complete_verifier_garbled": False}


if __name__ == "__main__":
    assert len(sys.argv) == 3, "usage: compare_matrix_v44.py RECEIPTS FIXTURES"
    print(json.dumps(main(*(Path(x) for x in sys.argv[1:])), indent=2))
