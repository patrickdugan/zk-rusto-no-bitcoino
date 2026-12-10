#!/usr/bin/env python3
"""Audit V42 construction, actual garbling and native connected receipts."""
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOCAL = json.loads((HERE / "connected_zerocheck_v42_receipt.json").read_text())
ARITH = json.loads((HERE / "zerocheck_v42_receipt.json").read_text())
C = LOCAL["circuit"]
KINDS = ["honest", "final_c", "zerocheck_final_a", "prefix_nonce"]


def read(path):
    return json.loads(path.read_text())


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def bit(data, index):
    return (data[index // 8] >> (index % 8)) & 1


def registration():
    a = ARITH["circuit"]
    t = read(HERE / "full_transcript_v41_receipt.json")["circuit"]
    assert (a["inputs"], a["outputs"], a["gates"], a["ands"]) == (24192, 11267, 5218269, 144498)
    assert (C["inputs"], C["outputs"], C["gates"], C["ands"]) == (165952, 45129, 38871941, 5098946)
    assert C["gates"] == t["gates"] + a["gates"] + 1
    assert C["ands"] == t["ands"] + a["ands"] + 1
    assert a["interpolationProducts"] == 127 and a["roundProducts"] == 51
    assert a["batchProducts"] == 24 and a["inverseCalls"] == 1
    assert a["ands"] == 178 * 675 + 24093 + 254 + 1
    assert C["conditional_ciphertext_bytes"] == 16 * C["ands"] == 81583136
    assert C["serialized_bytes"] == 24 + 4 * C["outputs"] + 12 * C["gates"] == 466643832
    assert (C["sharedProofBits"], C["derivedChallengeBits"], C["newFinalCProofBits"], C["auxiliaryWitnessBits"]) == (20736, 3328, 128, 0)
    assert C["zerocheckNetlistSha256"] == ARITH["netlist_sha256"]


def garble(directory, netlists):
    registration()
    assert read(directory / "construction.json") == C
    assert read(directory / "zerocheck-construction.json") == ARITH["circuit"]
    assert (directory / "run.exit").read_text().strip() == "0"
    fixtures = read(directory / "zerocheck-transcript-fixtures.json")
    assert fixtures["schema"] == "pqgc01b-zerocheck-transcript-fixtures/v42"
    assert fixtures["mode"] == "zerocheck-transcript" and len(fixtures["rows"]) == 4
    rows = fixtures["rows"]
    for i, row in enumerate(rows):
        assert {k: v for k, v in row.items() if k not in ("input_hex", "output_hex")} == LOCAL["fixtures"][i]
        data, output = bytes.fromhex(row["input_hex"]), bytes.fromhex(row["output_hex"])
        assert row["trial"] == i and row["kind"] == KINDS[i] and row["accept"] == int(i == 0)
        assert len(data) == 20744 and len(output) == (C["outputs"] + 7) // 8
        assert output[-1] >> (C["outputs"] % 8) == 0
        assert sha(data) == row["input_sha256"] and sha(output) == row["expected_output_sha256"]
        assert [bit(output, k) for k in (0, 33861, 33863, 33864)] == [row[k] for k in ("accept", "pow", "c_equal", "ab_equal")]
        if i:
            original = bytes.fromhex(rows[0]["input_hex"])
            assert sum((a ^ b).bit_count() for a, b in zip(original, data, strict=True)) == 1
    assert [rows[1][k] for k in ("pow", "c_equal", "ab_equal", "accept")] == [1, 0, 1, 0]
    report = read(directory / "zerocheck-transcript.json")
    marker = "PQGC_V42_GARBLE_SUMMARY "
    logs = [json.loads(x[len(marker):]) for x in (directory / "run.log").read_text().splitlines() if x.startswith(marker)]
    assert logs == [report] and report["schema"] == "pqgc01b-zerocheck-transcript-garbling/v42"
    assert report["arm"] == "zerocheck-transcript"
    assert (report["gsv_rev"], report["trace05b_rev"]) == ("af374b4a5bb5a805ecaea749c61ff446986e8f10", "795666a6ab0912b876aad3ef35b7f9dc187574dc")
    assert tuple(report[k] for k in ("input_bits", "output_bits", "gates", "nonfree_gates", "ciphertext_bytes")) == tuple(C[k] for k in ("inputs", "outputs", "gates", "ands", "conditional_ciphertext_bytes"))
    netlist = netlists / "zerocheck-transcript.pqgcpb"
    assert netlist.stat().st_size == C["serialized_bytes"]
    assert report["netlist_sha256"] == file_sha(netlist) == LOCAL["netlist_sha256"]
    assert file_sha(netlists / "zerocheck.pqgcpb") == ARITH["netlist_sha256"]
    assert report["label_bytes"] == 16 and report["gate_hasher"] == "AES-CCR"
    assert report["trials"] == len(report["rows"]) == 4 and report["parser_negative_cases"] == 6
    assert all(report[k] is False for k in ("complete_verifier_garbled", "malicious_garbling_qualified", "label_acquisition_qualified", "pq_security_qualified", "production_ready"))
    hashes = set()
    for i, (row, fixture) in enumerate(zip(report["rows"], rows, strict=True)):
        assert row["trial"] == i and row["input_sha256"] == fixture["input_sha256"] and row["expected_output_sha256"] == fixture["expected_output_sha256"]
        assert row["ciphertext_records"] == C["ands"] and row["ciphertext_bytes"] == 16 * C["ands"]
        assert (row["authenticated_input_wires"], row["authenticated_output_wires"], row["original_path_parity_checks"]) == (C["inputs"], C["outputs"], 4)
        assert row["cross_session_input_rejected"] is (i > 0)
        assert row["seed_replay_and_three_ct_mutations_checked"] is (i == 0)
        assert all(row[k] is True for k in ("wrong_bit_rejected", "wrong_label_rejected", "wrong_index_rejected", "wrong_output_commitment_rejected"))
        for key in ("ciphertext_sha256", "ciphertext_blake3", "ciphertext_merkle_root", "input_sha256", "expected_output_sha256"):
            assert re.fullmatch(r"[0-9a-f]{64}", row[key])
        assert row["ciphertext_sha256"] not in hashes
        hashes.add(row["ciphertext_sha256"])
    for key in ("garble_ns", "evaluate_ns", "trace_evaluate_ns", "cached_path_auth_ns"):
        values = sorted(row[key] for row in report["rows"])
        assert values[0] > 0 and report["median_" + key] == (values[1] + values[2]) // 2
    print(json.dumps({"schema": "pqgc01b-v42-zerocheck-garble-audit/v1", "trials": 4, "output_bits_authenticated": 4 * C["outputs"], "file_log_parity": True, **{k: report[k] for k in ("input_bits", "output_bits", "gates", "nonfree_gates", "ciphertext_bytes", "netlist_sha256", "median_evaluate_ns", "peak_process_rss_bytes")}}, indent=2))


def native(directory, garbled):
    registration()
    report, audit = read(directory / "v42-replay.json"), read(garbled / "comparison.json")
    assert report["schema"] == "pqgc01b-native-connected-replay/v42"
    assert audit["schema"] == "pqgc01b-v42-zerocheck-garble-audit/v1" and audit["trials"] == 4
    expected = {"nativeTraceRows": 666, "nativeOps": 657, "nativePowChecks": 109, "nativeStateSnapshots": 7, "prefixTraceRows": 92, "prefixOps": 90, "prefixPowChecks": 29, "prefixHashRows": 117, "suffixHashRows": 401, "fullHashRows": 518, "prefixSampledWords": 43, "archivedNativeProfilesChecked": 3, "nativeTraceByteChecks": 30448, "actualSourceSites": 3, "actualQueryChecks": 220, "actualCapBitChecks": 32768, "statementCapAliasByteChecks": 2048, "nativeSourceCount": 613, "sharedNativeInputBits": 1241540, "compactExternalBits": 1344576, "externalIncomingCvBits": 0, "connectedInputBits": 165952, "connectedOutputBits": 45129, "newFinalCProofBits": 128, "derivedBits": 16580, "connectedGateChecks": 38871941, "transcriptGateChecks": 33653671, "zerocheckGateChecks": 5218269, "arithmeticGateChecks": 144752989, "merkleGateChecks": 193069463, "actualClaimBitChecks": 256, "nativePhysicalOutputBitChecks": 180516, "savedFixtureOutputBitChecks": 180516, "nativeZerocheckProofAliasBytes": 2736, "nativeZerocheckChallengeAliasBytes": 512, "nativeZerocheckDiagnosticWords": 52, "nativeZerocheckClaimWords": 36, "nativeZerocheckBitChecks": 11267, "nativeInterpolationValueChecks": 268}
    for key, value in expected.items():
        assert report[key] == value, (key, report[key], value)
    for key in ("independentPrefixHistogramParity", "archivedHashHistogramParity", "nativePublicConstantsParity", "finalCTranscriptIsolation", "finalCConnectedV38Isolation"):
        assert report[key] is True
    assert report["connectedNetlistSha256"] == audit["netlist_sha256"] == LOCAL["netlist_sha256"]
    assert report["zerocheckNetlistSha256"] == ARITH["netlist_sha256"]
    assert report["arithmeticNetlistSha256"] == "61bf81c9135f67cbafc7b317b571a88672c24df217a559810866ba597a4b0328"
    assert report["savedFixtureKinds"] == [x["kind"] for x in report["cases"]] == KINDS
    expected_flags = [(1, 1, 1, 1, 1, 1, 1), (1, 0, 0, 1, 1, 1, 0), (0, 0, 1, 0, 0, 0, 0), (0, 0, 0, 0, 0, 0, 0)]
    for i, (case, flags) in enumerate(zip(report["cases"], expected_flags, strict=True)):
        assert tuple(case[k] for k in ("pow", "zerocheck", "cEqual", "abEqual", "arith", "merkle", "accept")) == flags
        if i:
            assert case["mutation"]["source"] == ("final_c", "zc_final_a", "nonce_zc_initial")[i - 1]
            assert 0 <= case["mutation"]["bit"] < 8 and case["mutation"]["search_trials"] == case["mutation"]["bit"] + 1
        else:
            assert case["mutation"] is None
        for key in ("input_sha256", "connected_input_sha256", "connected_output_sha256", "zerocheck_output_sha256", "arithmetic_output_sha256"):
            assert re.fullmatch(r"[0-9a-f]{64}", case[key])
    assert (directory / "native.exit").read_text().strip() == "0"
    lines = (directory / "native.log").read_text().splitlines()
    assert lines.count("PQGC_V42_NATIVE_DONE 1 64 16 18 2736 512 128 6 2") == 1
    for marker in ("PQGC_V41_NATIVE_DONE 92 90 29 117", "PQGC_V40_NATIVE_DONE 574 80 1 1", "PQGC_V39_NATIVE_DONE 105 14 3"):
        assert lines.count(marker) == 1
    assert [x for x in lines if x.startswith("PQGC_V38_SITE ")] == ["PQGC_V38_SITE 0 119 46 11 64 5", "PQGC_V38_SITE 1 60 16 10 32 5", "PQGC_V38_SITE 2 41 16 9 32 4"]
    old_negative = read(directory / "v41-parser-negatives.json")
    assert old_negative["schema"] == "pqgc01b-native-replay-parser-negatives/v41" and old_negative["rejected"] == 4
    assert old_negative["original_native_files_unchanged"] is True
    negative = read(directory / "v42-parser-negatives.json")
    assert negative["schema"] == "pqgc01b-native-replay-parser-negatives/v42"
    assert negative["rejected"] == len(negative["cases"]) == 6
    assert [(x["kind"], x["error"]) for x in negative["cases"]] == [
        ("final_c_encoding", "native final C encoding"),
        ("final_c_claim_alias", "native final C claim alias"),
        ("derived_rho", "zerocheck challenge alias zc_r_0"),
        ("derived_outer", "zerocheck challenge alias zc_outer"),
        ("public_friendly", "native friendly challenge"),
        ("geometry", "native zerocheck schema/geometry"),
    ]
    assert negative["original_native_files_unchanged"] is True
    assert negative["source_script_sha256"] == file_sha(HERE / "replay_native_v42.mjs")
    assert all(x["rejected"] is True and x["exit"] == 1 for x in negative["cases"])
    print(json.dumps({"schema": "pqgc01b-v42-native-linked-audit/v1", "actual_connected_garblings": 4, "native_replay": report, "native_parser_controls": negative, "prior_parser_control_count": 4, "scope": "Fixed Phi8 zerocheck, full transcript and modular V38/V37 replay. Lincheck, ring-switch, merged/assist endpoints and matrix arithmetic remain open."}, indent=2))


if __name__ == "__main__":
    assert len(sys.argv) == 4, "usage: compare_zerocheck_v42.py garble|native RECEIPT_DIR NETLIST_OR_GARBLE_DIR"
    if sys.argv[1] == "garble":
        garble(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        assert sys.argv[1] == "native"
        native(Path(sys.argv[2]), Path(sys.argv[3]))
