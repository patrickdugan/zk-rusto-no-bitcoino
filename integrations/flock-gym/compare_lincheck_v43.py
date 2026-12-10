#!/usr/bin/env python3
"""Audit V43 lincheck derivation, actual garbling and native connected receipts."""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOCAL = json.loads((HERE / "connected_lincheck_v43_receipt.json").read_text())
ARITH = json.loads((HERE / "lincheck_v43_receipt.json").read_text())
PRIOR = json.loads((HERE / "connected_zerocheck_v42_receipt.json").read_text())
C = LOCAL["circuit"]
KINDS = ["honest", "final_c", "lincheck_round_regrind", "lincheck_partial_regrind"]
UPSTREAM_FLAGS = [1, 0, 1, 1]
ACCEPTANCE = "Output bit 0 is V42 transcript and zerocheck acceptance; V43 exports derived claims and MatrixAssertion fields for a separate matrix discharge."
MATRIX_SCOPE = "Fixed Phi8 lincheck claim derivation and all 93 scalar inputs needed by the ordinary native MatrixAssertion check, composed with V42 and modular V38/V37 replay. Matrix, ring-switch and merged/assist arithmetic discharge remain pending. Output bit 0 retains upstream V42 transcript and zerocheck acceptance."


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
    a, p = ARITH["circuit"], PRIOR["circuit"]
    assert LOCAL["schema"] == "pqgc01b-connected-lincheck-registration/v43"
    assert ARITH["schema"] == "pqgc01b-lincheck-registration/v43"
    assert LOCAL["upstream"] == ARITH["upstream"] == "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
    assert (a["inputs"], a["outputs"], a["gates"], a["ands"]) == (16256, 20864, 1966047, 54000)
    assert (C["inputs"], C["outputs"], C["gates"], C["ands"]) == (165952, 65993, 40837988, 5152946)
    assert C["gates"] == p["gates"] + a["gates"]
    assert C["ands"] == p["ands"] + a["ands"]
    assert C["outputs"] == p["outputs"] + a["outputs"]
    assert C["inputs"] == p["inputs"]
    assert (a["initialProducts"], a["roundProducts"], a["interpolationProducts"], a["primitiveProducts"]) == (1, 16, 63, 80)
    assert a["ands"] == a["primitiveProducts"] * 675
    assert C["conditional_ciphertext_bytes"] == 16 * C["ands"] == 82447136
    assert C["serialized_bytes"] == 24 + 4 * C["outputs"] + 12 * C["gates"] == 490319852
    assert (C["sharedProofBits"], C["derivedZerocheckClaimBits"], C["derivedChallengeBits"], C["newExternalInputBits"]) == (10240, 4608, 1408, 0)
    assert C["conjunctionAnds"] == a["arithmeticAcceptanceBits"] == 0
    assert C["priorNetlistSha256"] == PRIOR["netlist_sha256"]
    assert C["lincheckNetlistSha256"] == ARITH["netlist_sha256"]
    assert C["matrixDischargePending"] is a["matrixDischargePending"] is True
    assert C["matrixAssertionWords"] == a["matrixAssertionWords"] == 93
    assert C["upstreamAccepted"] == sum(UPSTREAM_FLAGS)
    assert C["acceptanceSemantics"] == LOCAL["acceptance"]["semantics"] == "Existing V42 transcript and zerocheck acceptance only"
    assert LOCAL["acceptance"]["matrix_discharge_pending"] is ARITH["acceptance"]["matrix_discharge_pending"] is True
    assert LOCAL["acceptance"]["complete_verifier_garbled"] is ARITH["acceptance"]["complete_verifier_garbled"] is False
    assert LOCAL["output_layout"] == {"v42_upstream_accept_bit": 0, "v42_output_bits": 45129, "lincheck_start_bit": 45129, "lincheck_output_words": 163, "ab_claim_start_bit": 49481, "c_claim_start_bit": 51785, "matrix_assertion_start_bit": 54089, "matrix_assertion_words": 93, "new_acceptance_bits": 0}


def registered_sources():
    script = "import {schedule42} from './connect_zerocheck_v42.mjs'; console.log(JSON.stringify(schedule42().sources));"
    sources = json.loads(subprocess.check_output(["node", "--input-type=module", "-e", script], cwd=HERE, text=True))
    at = 0
    for source in sources:
        assert source["offset"] == at and source["bytes"] > 0
        at += source["bytes"]
        if source["name"].startswith("nonce_"):
            assert source["bytes"] == 8
    assert at == C["inputs"] // 8 == 20744
    by_name = {source["name"]: source for source in sources}
    assert len(by_name) == len(sources)
    assert [(by_name[name]["offset"], by_name[name]["bytes"]) for name in ("final_c", "lc_one_0", "lc_z_partial")] == [(20728, 16), (2752, 16), (3072, 1024)]
    return sources, by_name


def audit_fixtures(path):
    assert path.stat().st_size <= 4 * 1024 * 1024
    fixtures = read(path)
    assert fixtures["schema"] == "pqgc01b-lincheck-transcript-fixtures/v43"
    assert fixtures["mode"] == "lincheck-transcript" and len(fixtures["rows"]) == 4
    rows = fixtures["rows"]
    sources, by_name = registered_sources()
    original = bytes.fromhex(rows[0]["input_hex"])
    original_output = bytes.fromhex(rows[0]["output_hex"])
    mutations = []
    for i, row in enumerate(rows):
        assert {k: v for k, v in row.items() if k not in ("input_hex", "output_hex")} == LOCAL["fixtures"][i]
        data, output = bytes.fromhex(row["input_hex"]), bytes.fromhex(row["output_hex"])
        assert row["trial"] == i and row["kind"] == KINDS[i] and row["accept"] == UPSTREAM_FLAGS[i]
        assert row["matrix_discharge_pending"] is True
        assert len(data) == 20744 and len(output) == (C["outputs"] + 7) // 8
        assert output[-1] >> (C["outputs"] % 8) == 0
        assert sha(data) == row["input_sha256"] and sha(output) == row["expected_output_sha256"]
        assert [bit(output, k) for k in (0, 33861, 33863, 33864)] == [row[k] for k in ("accept", "pow", "c_equal", "ab_equal")]
        changes = []
        for source in sources:
            start, end = source["offset"], source["offset"] + source["bytes"]
            bits = sum((a ^ b).bit_count() for a, b in zip(original[start:end], data[start:end], strict=True))
            if bits:
                changes.append({"name": source["name"], "bits": bits})
        changed_bits = sum(x["bits"] for x in changes)
        changed_lincheck_bits = sum(bit(original_output, j) != bit(output, j) for j in range(45129, C["outputs"]))
        if i == 0:
            assert row["mutation"] is None and not changes and changed_lincheck_bits == 0
            nonce_sources = nonce_bits = 0
        else:
            mutation = row["mutation"]
            target = ("final_c", "lc_one_0", "lc_z_partial")[i - 1]
            proof_changes = [x for x in changes if not x["name"].startswith("nonce_")]
            nonces = [x for x in changes if x["name"].startswith("nonce_")]
            nonce_sources, nonce_bits = len(nonces), sum(x["bits"] for x in nonces)
            assert proof_changes == [{"name": target, "bits": 1}]
            assert mutation == {"source": target, "proofBits": 1, "regrind": i > 1, "nonceSources": nonce_sources, "nonceBits": nonce_bits, "changedSources": changes}
            assert all(by_name[x["name"]]["offset"] >= by_name[target]["offset"] + by_name[target]["bytes"] for x in nonces)
            if i == 1:
                assert changed_bits == 1 and nonce_bits == changed_lincheck_bits == 0
                assert [j for j in range(C["outputs"]) if bit(original_output, j) != bit(output, j)] == [0, 33862, 33863]
            else:
                assert nonce_bits > 0 and changed_lincheck_bits > 0
        mutations.append({"trial": i, "kind": KINDS[i], "changed_input_bits": changed_bits, "nonce_sources": nonce_sources, "nonce_bits": nonce_bits, "changed_lincheck_output_bits": changed_lincheck_bits})
    assert [rows[1][k] for k in ("pow", "c_equal", "ab_equal", "accept")] == [1, 0, 1, 0]
    return rows, mutations


def garble(directory, netlists):
    registration()
    assert read(directory / "construction.json") == C
    assert read(directory / "lincheck-construction.json") == ARITH["circuit"]
    assert (directory / "run.exit").read_text().strip() == "0"
    rows, mutations = audit_fixtures(directory / "lincheck-transcript-fixtures.json")
    report = read(directory / "lincheck-transcript.json")
    marker = "PQGC_V43_GARBLE_SUMMARY "
    lines = (directory / "run.log").read_text().splitlines()
    logs = [json.loads(x[len(marker):]) for x in lines if x.startswith(marker)]
    assert logs == [report] and report["schema"] == "pqgc01b-lincheck-transcript-garbling/v43"
    assert [x for x in lines if x.startswith("PQGC_V43_PROGRESS ")] == [f"PQGC_V43_PROGRESS lincheck-transcript {i}/4" for i in range(1, 5)]
    assert report["arm"] == "lincheck-transcript"
    assert (report["gsv_rev"], report["trace05b_rev"]) == ("af374b4a5bb5a805ecaea749c61ff446986e8f10", "795666a6ab0912b876aad3ef35b7f9dc187574dc")
    assert tuple(report[k] for k in ("input_bits", "output_bits", "gates", "nonfree_gates", "ciphertext_bytes")) == tuple(C[k] for k in ("inputs", "outputs", "gates", "ands", "conditional_ciphertext_bytes"))
    netlist = netlists / "lincheck-transcript.pqgcpb"
    assert netlist.stat().st_size == C["serialized_bytes"]
    assert report["netlist_sha256"] == file_sha(netlist) == LOCAL["netlist_sha256"]
    assert file_sha(netlists / "lincheck.pqgcpb") == ARITH["netlist_sha256"]
    assert file_sha(netlists / "zerocheck-transcript.pqgcpb") == PRIOR["netlist_sha256"]
    assert report["label_bytes"] == 16 and report["gate_hasher"] == "AES-CCR"
    assert report["trials"] == len(report["rows"]) == 4 and report["parser_negative_cases"] == 6
    assert report["fixture_kinds"] == KINDS and report["expected_upstream_accept_flags"] == UPSTREAM_FLAGS
    assert report["matrix_discharge_pending"] is True and report["acceptance_semantics"] == ACCEPTANCE
    assert all(report[k] is False for k in ("complete_verifier_garbled", "malicious_garbling_qualified", "label_acquisition_qualified", "pq_security_qualified", "production_ready"))
    hashes = set()
    for i, (row, fixture) in enumerate(zip(report["rows"], rows, strict=True)):
        assert row["trial"] == i and row["input_sha256"] == fixture["input_sha256"] and row["expected_output_sha256"] == fixture["expected_output_sha256"]
        assert row["upstream_accept"] is bool(UPSTREAM_FLAGS[i])
        assert row["ciphertext_records"] == C["ands"] and row["ciphertext_bytes"] == 16 * C["ands"]
        assert (row["authenticated_input_wires"], row["authenticated_output_wires"], row["original_path_parity_checks"]) == (C["inputs"], C["outputs"], 4)
        assert row["trace_checkpoint_count"] == C["gates"] // (1 << 16)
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
    assert not list(directory.rglob("*.ct"))
    return {"schema": "pqgc01b-v43-lincheck-garble-audit/v1", "trials": 4, "input_bits_authenticated": 4 * C["inputs"], "output_bits_authenticated": 4 * C["outputs"], "file_log_parity": True, "fixture_mutation_source_ranges_verified": True, "fixture_mutations": mutations, "expected_upstream_accept_flags": UPSTREAM_FLAGS, "matrix_discharge_pending": True, "acceptance_semantics": ACCEPTANCE, "distinct_ciphertext_sha256_values": len(hashes), "raw_ciphertext_files_remaining": 0, **{k: report[k] for k in ("input_bits", "output_bits", "gates", "nonfree_gates", "ciphertext_bytes", "netlist_sha256", "median_evaluate_ns", "peak_process_rss_bytes")}}


def native(directory, garbled):
    registration()
    report, audit = read(directory / "v43-replay.json"), read(garbled / "comparison.json")
    assert report["schema"] == "pqgc01b-native-connected-replay/v43"
    assert audit["schema"] == "pqgc01b-v43-lincheck-garble-audit/v1" and audit["trials"] == 4
    assert audit["input_bits_authenticated"] == 4 * C["inputs"]
    assert audit["output_bits_authenticated"] == 4 * C["outputs"]
    assert audit["file_log_parity"] is audit["fixture_mutation_source_ranges_verified"] is True
    assert audit["expected_upstream_accept_flags"] == UPSTREAM_FLAGS
    assert audit["matrix_discharge_pending"] is True and audit["acceptance_semantics"] == ACCEPTANCE
    expected = {
        "nativeTraceRows": 666, "nativeOps": 657, "nativePowChecks": 109,
        "nativeStateSnapshots": 7, "prefixTraceRows": 92, "prefixOps": 90,
        "prefixPowChecks": 29, "prefixHashRows": 117, "suffixHashRows": 401,
        "fullHashRows": 518, "prefixSampledWords": 43,
        "archivedNativeProfilesChecked": 3, "nativeTraceByteChecks": 30448,
        "actualSourceSites": 3, "actualQueryChecks": 220, "actualCapBitChecks": 32768,
        "statementCapAliasByteChecks": 2048, "nativeSourceCount": 613,
        "sharedNativeInputBits": 1241540, "compactExternalBits": 1344576,
        "externalIncomingCvBits": 0, "connectedInputBits": 165952,
        "connectedOutputBits": 65993, "newFinalCProofBits": 128,
        "newLincheckExternalInputBits": 0, "derivedBits": 16580,
        "derivedPrefixCvBits": 256, "derivedPrefixChallengeBits": 5504,
        "derivedRhoBits": 1920, "derivedHandoffBits": 256, "pendingJoinBits": 256,
        "connectedGateChecks": 40837988, "connectedAndChecks": 5152946,
        "priorV42GateChecks": 38871941, "transcriptGateChecks": 33653671,
        "zerocheckGateChecks": 5218269, "lincheckGateChecks": 1966047,
        "lincheckAndChecks": 54000, "arithmeticGateChecks": 144752989,
        "merkleGateChecks": 193069463, "actualClaimBitChecks": 256,
        "nativePhysicalOutputBitChecks": 263972, "savedFixtureOutputBitChecks": 263972,
        "physicalPriorOutputBitChecks": 180516,
        "nativeStandaloneLincheckOutputBitChecks": 83456,
        "nativeZerocheckProofAliasBytes": 2736, "nativeZerocheckChallengeAliasBytes": 512,
        "nativeZerocheckDiagnosticWords": 52, "nativeZerocheckClaimWords": 36,
        "nativeZerocheckBitChecks": 11267, "nativeInterpolationValueChecks": 268,
        "nativeZeroDenominatorMask": 0, "nativeLincheckProofAliasBytes": 1368,
        "nativeLincheckChallengeAliasBytes": 176,
        "nativeLincheckZerocheckClaimAliasBytes": 576,
        "nativeLincheckInputWords": 127, "nativeLincheckOutputWords": 163,
        "nativeLincheckDiagnosticWords": 34, "nativeLincheckClaimWords": 36,
        "nativeLincheckMatrixWords": 93, "nativeLincheckRingAliasWords": 36,
        "nativeLincheckNamedWordChecks": 352, "nativeLincheckInputBitChecks": 16256,
        "nativeLincheckOutputBitChecks": 20864,
        "nativeLincheckInterpolationValueChecks": 70, "nativeLincheckNodeIndex": -1,
        "nativeMatrixCombWords": 64, "arithmeticAcceptanceBitsAdded": 0,
    }
    for key, value in expected.items():
        assert report[key] == value, (key, report[key], value)
    for key in (
        "independentPrefixHistogramParity", "archivedHashHistogramParity",
        "nativePublicConstantsParity", "finalCTranscriptIsolation",
        "finalCLincheckIsolation", "finalCConnectedV38Isolation",
        "nativeCapturedMatrixRhsParity", "reportedPairMutationAccepted",
        "reportedPairMutationPreservesOutgoing", "reportedPairLengthRejected",
        "matrixDischargePending", "ringSwitchArithmeticPending", "mergedAssistArithmeticPending",
    ):
        assert report[key] is True, key
    assert report["nativeMatrixNnz"] == [27251212, 17191286, 16384]
    assert report["connectedNetlistSha256"] == audit["netlist_sha256"] == LOCAL["netlist_sha256"]
    assert report["lincheckNetlistSha256"] == ARITH["netlist_sha256"]
    assert report["zerocheckNetlistSha256"] == read(HERE / "zerocheck_v42_receipt.json")["netlist_sha256"]
    assert report["arithmeticNetlistSha256"] == "61bf81c9135f67cbafc7b317b571a88672c24df217a559810866ba597a4b0328"
    assert report["savedFixtureKinds"] == [x["kind"] for x in report["cases"]] == KINDS
    assert report["savedUpstreamAccepted"] == report["nativeUpstreamAccepted"] == UPSTREAM_FLAGS
    assert report["nativeRetainedAccepted"] == [1, 0, 0, 0]
    _, by_name = registered_sources()
    expected_flags = [
        (1, 1, 1, 1, 1, 1, 1, 1),
        (1, 0, 0, 1, 1, 1, 0, 0),
        (1, 1, 1, 1, 0, 0, 1, 0),
        (1, 1, 1, 1, 0, 0, 1, 0),
    ]
    digest_keys = ("input_sha256", "connected_input_sha256", "connected_output_sha256", "zerocheck_output_sha256", "lincheck_output_sha256", "arithmetic_output_sha256")
    for i, (case, flags) in enumerate(zip(report["cases"], expected_flags, strict=True)):
        assert tuple(case[k] for k in ("pow", "zerocheck", "cEqual", "abEqual", "arith", "merkle", "upstreamAccepted", "retainedAccepted")) == flags
        assert case["matrixDischargePending"] is True
        assert case["upstreamAccepted"] == (case["pow"] & case["zerocheck"])
        assert case["zerocheck"] == (case["cEqual"] & case["abEqual"])
        assert case["retainedAccepted"] == (case["upstreamAccepted"] & case["arith"] & case["merkle"])
        if i:
            mutation = case["mutation"]
            target = ("final_c", "lc_one_0", "lc_z_partial")[i - 1]
            assert mutation["source"] == target and mutation["proofBits"] == 1
            assert mutation["regrind"] is (i > 1)
            changes = mutation["changedSources"]
            assert len({x["name"] for x in changes}) == len(changes)
            assert all(x["name"] in by_name and isinstance(x["bits"], int) and 0 < x["bits"] <= 8 * by_name[x["name"]]["bytes"] for x in changes)
            assert [x for x in changes if not x["name"].startswith("nonce_")] == [{"name": target, "bits": 1}]
            nonces = [x for x in changes if x["name"].startswith("nonce_")]
            assert mutation["nonceSources"] == len(nonces)
            assert mutation["nonceBits"] == sum(x["bits"] for x in nonces)
            assert all(by_name[x["name"]]["offset"] >= by_name[target]["offset"] + by_name[target]["bytes"] for x in nonces)
            if i == 1:
                assert mutation["nonceSources"] == mutation["nonceBits"] == 0
            else:
                assert mutation["nonceSources"] > 0 and mutation["nonceBits"] > 0
        else:
            assert case["mutation"] is None
        for key in digest_keys:
            assert re.fullmatch(r"[0-9a-f]{64}", case[key]), key
    first, final_c, round_regrind, partial_regrind = report["cases"]
    assert final_c["lincheck_output_sha256"] == first["lincheck_output_sha256"]
    assert final_c["arithmetic_output_sha256"] == first["arithmetic_output_sha256"]
    for case in (round_regrind, partial_regrind):
        assert case["zerocheck_output_sha256"] == first["zerocheck_output_sha256"]
        assert case["lincheck_output_sha256"] != first["lincheck_output_sha256"]
        assert case["arithmetic_output_sha256"] != first["arithmetic_output_sha256"]
    for key in ("input_sha256", "connected_input_sha256", "connected_output_sha256"):
        assert len({case[key] for case in report["cases"]}) == 4
    for key in ("native_lincheck_sha256", "native_lincheck_controls_sha256", "native_zerocheck_sha256", "native_public_constants_sha256", "prefix_trace_sha256", "merged_trace_sha256", "native_trace_sha256"):
        assert re.fullmatch(r"[0-9a-f]{64}", report[key])
    assert (directory / "native.exit").read_text().strip() == "0"
    lines = (directory / "native.log").read_text().splitlines()
    for marker in (
        "PQGC_V43_NATIVE_DONE 1 8 64 11 1368 176 127 163 93 36 64 6 1 1",
        "PQGC_V42_NATIVE_DONE 1 64 16 18 2736 512 128 6 2",
        "PQGC_V41_NATIVE_DONE 92 90 29 117",
        "PQGC_V40_NATIVE_DONE 574 80 1 1",
        "PQGC_V39_NATIVE_DONE 105 14 3",
    ):
        assert lines.count(marker) == 1, marker
    assert [x for x in lines if x.startswith("PQGC_V38_SITE ")] == ["PQGC_V38_SITE 0 119 46 11 64 5", "PQGC_V38_SITE 1 60 16 10 32 5", "PQGC_V38_SITE 2 41 16 9 32 4"]
    previous = read(directory / "v41-parser-negatives.json")
    assert previous["schema"] == "pqgc01b-native-replay-parser-negatives/v41"
    assert previous["rejected"] == len(previous["cases"]) == 4
    assert previous["original_native_files_unchanged"] is True
    assert previous["source_script_sha256"] == file_sha(HERE / "replay_native_v41.mjs")
    assert all(x["rejected"] is True and x["exit"] == 1 for x in previous["cases"])
    zerocheck_negative = read(directory / "v42-parser-negatives.json")
    assert zerocheck_negative["schema"] == "pqgc01b-native-replay-parser-negatives/v42"
    assert zerocheck_negative["rejected"] == len(zerocheck_negative["cases"]) == 6
    assert [(x["kind"], x["error"]) for x in zerocheck_negative["cases"]] == [
        ("final_c_encoding", "native final C encoding"),
        ("final_c_claim_alias", "native final C claim alias"),
        ("derived_rho", "zerocheck challenge alias zc_r_0"),
        ("derived_outer", "zerocheck challenge alias zc_outer"),
        ("public_friendly", "native friendly challenge"),
        ("geometry", "native zerocheck schema/geometry"),
    ]
    assert zerocheck_negative["original_native_files_unchanged"] is True
    assert zerocheck_negative["source_script_sha256"] == file_sha(HERE / "replay_native_v42.mjs")
    assert all(x["rejected"] is True and x["exit"] == 1 for x in zerocheck_negative["cases"])
    negative = read(directory / "v43-parser-negatives.json")
    assert negative["schema"] == "pqgc01b-native-replay-parser-negatives/v43"
    assert negative["rejected"] == len(negative["cases"]) == 8
    assert [(x["kind"], x["error"]) for x in negative["cases"]] == [
        ("round_pairs_encoding", "native lincheck encoding round_pairs"),
        ("proof_source_alias", "lincheck proof alias lc_one_0"),
        ("derived_rho", "lincheck challenge alias lc_r_0"),
        ("zerocheck_claim_alias", "native lincheck zerocheck claim alias"),
        ("matrix_output_alias", "native lincheck matrix output alias"),
        ("ring_claim_alias", "native lincheck ring aliases"),
        ("matrix_rhs", "native captured real matrix endpoint"),
        ("geometry", "registered native lincheck geometry"),
    ]
    assert negative["original_native_files_unchanged"] is negative["original_native_trace_unchanged"] is True
    assert negative["source_script_sha256"] == file_sha(HERE / "replay_native_v43.mjs")
    assert negative["negative_script_sha256"] == file_sha(HERE / "negative_native_v43.py")
    assert all(x["rejected"] is True and x["exit"] == 1 for x in negative["cases"])
    return {"schema": "pqgc01b-v43-native-linked-audit/v1", "actual_connected_garblings": 4, "native_replay": report, "native_parser_controls": negative, "prior_parser_control_count": 10, "prior_parser_control_counts": {"v41": 4, "v42": 6}, "new_parser_control_count": 8, "matrix_discharge_pending": True, "acceptance_semantics": ACCEPTANCE, "scope": MATRIX_SCOPE}


if __name__ == "__main__":
    assert len(sys.argv) == 4, "usage: compare_lincheck_v43.py garble|native RECEIPT_DIR NETLIST_OR_GARBLE_DIR"
    if sys.argv[1] == "garble":
        result = garble(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        assert sys.argv[1] == "native"
        result = native(Path(sys.argv[2]), Path(sys.argv[3]))
    print(json.dumps(result, indent=2))
