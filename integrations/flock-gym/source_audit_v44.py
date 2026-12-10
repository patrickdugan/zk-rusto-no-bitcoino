#!/usr/bin/env python3
"""Reconcile the V44 matrix semantics, independent controls and source pins."""
import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import ledger_v44

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
UPSTREAM = ledger_v44.UPSTREAM
NATIVE_SOURCES = {
    **ledger_v44.NATIVE_SOURCES,
    "crates/flock-field/src/phi8.rs": "442fff740ad2371e980a684e93a070b5b858929531b0ae5a0f7f016c2f2ecb9d",
    "crates/flock-core/src/r1cs.rs": "25617e890d9fc637ef44001db0c6cd18426c4899539e6d8b3acbe01237d507d6",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(name):
    return json.loads((HERE / name).read_text())


def function(source, signature):
    start = source.index(signature)
    opening = source.index("{", start)
    level = 1
    position = opening + 1
    while level:
        char = source[position]
        level += (char == "{") - (char == "}")
        position += 1
    return source[start:position], source[:start].count("\n") + 1, source[:position].count("\n") + 1


def audit(upstream):
    head = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True).strip()
    assert head == UPSTREAM
    sources = {}
    for path, expected in NATIVE_SOURCES.items():
        raw = subprocess.check_output(["git", "-C", str(upstream), "show", f"{UPSTREAM}:{path}"])
        assert sha(raw) == expected, path
        sources[path] = raw.decode()
    union = sources["crates/flock-core/src/lincheck/union.rs"]
    lincheck = sources["crates/flock-core/src/lincheck.rs"]
    ordinary, first, last = function(union, "    pub fn check(\n")
    reported, reported_first, reported_last = function(union, "    pub fn check_reported(")
    partial, partial_first, partial_last = function(union, "pub fn union_comb_partial(")
    marginals, marginals_first, marginals_last = function(union, "fn slot_marginals(")
    assert "Some(self.alpha)" in ordinary and "self.z_skip.weights(k_skip)" in ordinary
    assert "&self.x_inner_rest" in ordinary and "comb[col] += *beta;" in ordinary
    assert "union_comb_partial(registry, &combs, &self.rr, k_skip)" in ordinary
    assert "self.target != inner_product(&comb_partial, &self.z_partial)" in ordinary
    for unused in ("self.pin_point", "self.pin_evals", "self.evals", "self.linear_evals"):
        assert unused not in ordinary, unused
    assert ".zip(&self.evals)" in reported
    assert "fold_alpha_batched(alpha, &u0)" in marginals
    assert "build_eq_table(&rr[..inner])" in partial
    assert "IndexOrder::LowToHigh" in function(lincheck, "pub fn build_eq_table(")[0]
    assert "SkipPoint::Phi8(z) => lagrange_weights_naive(k_skip, *z)" in lincheck

    controls = read("matrix_controls_v44_receipt.json")
    connected = read("connected_matrix_controls_v44_receipt.json")
    native = read("native_v44_capture_receipt.json")
    production = read("matrix_hostile_v44_receipt.json")
    construction = read("matrix_program_v44_receipt.json")
    replay = read("native_v44_replay_receipt.json")
    ledger = ledger_v44.audit(str(upstream))
    assert ledger == read("ledger_v44_receipt.json")
    for receipt, mapping in ((controls, "sourceSha256"), (connected, "sourceSha256"), (native, "sources"), (replay, "sources")):
        for path, expected in receipt[mapping].items():
            assert sha((HERE / path).read_bytes()) == expected, path
    assert production["passed"] and production["positiveBoundaryControls"] == 1 and production["hostileCases"] == 27
    assert production["runnerSourceSha256"] == sha((HERE / "pqgc01b_matrix_v44_garble.rs").read_bytes())
    assert production["harnessSourceSha256"] == sha((HERE / "matrix_hostile_v44.py").read_bytes())
    assert controls["program"]["programSha256"] == construction["programSha256"] == production["programSha256"]
    for left, right in (("operations", "programOperations"), ("opcodeCounts", "opcodeCounts"), ("maxWordFanout", "maxWordFanout"), ("standaloneGates", "standaloneGates"), ("standaloneAnds", "standaloneAnds"), ("connectedGates", "connectedGates"), ("connectedAnds", "connectedAnds")):
        assert controls["program"][left] == construction[right]
    assert construction["removedDeadWordOperations"] == 2735
    assert native["certificate"]["ordinary_matrix_check_preserved"] is True
    assert native["constant_pin"] == 11706 and native["matrix_nnz"] == [27251212, 17191286, 16384]
    assert controls["packet"]["nativeReadWords"] == native["native_read_words"] == 84
    assert controls["packet"]["ignoredWords"] == native["ignored_packet_words"] == list(range(83, 92))
    assert native["captures"]["matrix44-cases.json"]["sha256"] == controls["native"]["nativeCasesSha256"]
    assert connected["fixtureSha256"] == replay["fixtures"]["connected"]["sha256"]
    assert [(x["priorAcceptance"], x["matrixEquality"], x["combinedAcceptance"]) for x in connected["rows"]] == [(True, True, True), (False, True, False), (True, False, False), (True, False, False)]

    runner = (HERE / "pqgc01b_matrix_v44_garble.rs").read_text()
    assert 'assert_eq!(program_sha,PROGRAM_SHA,"registered matrix program digest")' in runner
    assert 'ctx.with_named_child(*b"V44MUL01"' in runner
    assert "matrix(ctx,&old[MATRIX_START..MATRIX_START+93*128],p,mul)" in runner
    assert "gate(ctx,old[0],m[0],true)" in runner
    assert "stats.skipped_ands,0" in runner and "self.stats.live,0" in runner
    assert "AesCcrGateHasher" in runner and "OsRng.fill_bytes(&mut seed)" in runner

    # Archive verification uses each V43 member's saved bytes. The current
    # workflow and landing documentation have their own V44 revisions.
    old_bundle = read("sources_v43_receipt.json")
    archive_path = HERE / old_bundle["bundle"]
    assert sha(archive_path.read_bytes()) == old_bundle["sha256"]
    with zipfile.ZipFile(archive_path) as archive:
        assert len(archive.infolist()) == old_bundle["member_count"]
        for path, expected in old_bundle["source_sha256"].items():
            assert sha(archive.read(path)) == expected, path

    # The six-coordinate outer equality table can use the same projected
    # support rule. This audit records a future reduction; V44 keeps 62.
    active = [0] + list(range(2, 46))
    counts = [len({h & mask for h in active}) for mask in range(64)]
    remaining = [0] * 64
    next_bit = [-1] * 64
    for mask in range(62, -1, -1):
        choices = [(counts[mask] + remaining[mask | (1 << bit)], bit) for bit in range(6) if not (mask >> bit & 1)]
        remaining[mask], next_bit[mask] = min(choices)
    mask = 0
    order = []
    while mask != 63:
        order.append(next_bit[mask])
        mask |= 1 << next_bit[mask]
    assert remaining[0] - 1 == 46 and order == [4, 5, 1, 2, 3, 0]

    local = [
        "source_audit_v44.py", "ledger_v44.py", "ledger_v44_receipt.json",
        "matrix_program_v44.mjs", "matrix_program_v44_receipt.json",
        "matrix_controls_v44.mjs", "matrix_controls_v44_receipt.json",
        "connected_matrix_controls_v44.mjs", "connected_matrix_controls_v44_receipt.json",
        "matrix_hostile_v44.py", "matrix_hostile_v44_receipt.json",
        "instrument_v44_reference.py", "matrix_capture_v44.rs", "native_matrix_v44.rs",
        "capture_native_v44_receipt.py", "native_v44_capture_receipt.json",
        "replay_native_v44.mjs", "native_v44_replay_receipt.json",
        "pqgc01b_matrix_v44_garble.rs", "compare_matrix_v44.py", "time_command_v44.py",
    ]
    return {
        "schema": "pqgc01b-matrix-source-audit/v44",
        "passed": True,
        "upstream": UPSTREAM,
        "nativeSourceSha256": NATIVE_SOURCES,
        "localSourceSha256": {name: sha((HERE / name).read_bytes()) for name in local},
        "nativeSourceRanges": {
            "ordinaryMatrixCheck": [first, last],
            "reportedEvaluationRoute": [reported_first, reported_last],
            "slotMarginals": [marginals_first, marginals_last],
            "unionCombPartial": [partial_first, partial_last],
        },
        "ordinaryMatrixFormula": {
            "field": "GF(2^128), polynomial x^128+x^7+x^2+x+1, little-endian words",
            "rowWeights": "u[s+64*h] = LagrangeS(z_skip)[s] * eq(x_inner_rest)[h]",
            "comb": "comb[c] = alpha * (A^T*u)[c] + (B^T*u)[c] + beta * [c=11706]",
            "partial": "comb_partial[s] = sum_h eq(rr)[h] * comb[s+64*h]",
            "acceptance": "target = sum_s comb_partial[s] * z_partial[s]",
            "skipDomain": "Phi8 nodes 0 through 63",
            "coordinateOrder": "LSB-first; rr is already reversed by V43",
            "matrixWidth": 16384,
            "matrixNnz": native["matrix_nnz"],
            "constantPin": 11706,
            "pinCombIndex": 58,
            "pinHighIndex": 182,
            "pinRankBlock": 45,
            "pinRankLocalColumn": 186,
            "pinRankCoefficientIndex": 373,
            "pinTerm": "beta * eq(rr)[182] * z_partial[58]",
            "fullCount": 256,
            "nu": 8,
            "slotPrefixBits": 0,
            "eta": None,
            "zeroedWordColumns": [],
            "matrixCRead": False,
            "reportedMatrixEvaluationsRead": False,
            "pinPointRead": False,
            "pinEvaluationRead": False,
        },
        "packet": controls["packet"],
        "programAudit": {
            "programSha256": construction["programSha256"],
            "operations": construction["programOperations"],
            "removedDeadWordOperations": construction["removedDeadWordOperations"],
            "maxWordFanout": construction["maxWordFanout"],
            "opcodeCounts": construction["opcodeCounts"],
            "products": controls["plans"]["fieldProducts"],
            "tensorSchedule": controls["plans"]["tensor"],
            "rankSchedule": controls["plans"]["rank"],
            "fixedLinearBasisChecks": 768,
            "noDeadOperationsAfterPruning": True,
        },
        "nativeAndOracleEvidence": {
            "ordinaryNativeCases": 21,
            "nativeCalls": 27,
            "acceptedCases": 17,
            "rejectedCases": 4,
            "ignoredWordInvarianceCases": 9,
            "independentCombWordChecks": 1408,
            "programCaseChecks": 21,
            "forwardSymbolicRows": 32768,
            "balancedSymbolicColumns": 32768,
            "rankSymbolicForms": 32768,
            "connectedCases": 4,
            "connectedFlags": [[int(x["priorAcceptance"]), int(x["matrixEquality"]), int(x["combinedAcceptance"])] for x in connected["rows"]],
        },
        "productionRunnerReview": {
            "registeredProgramDigestEnforced": True,
            "registeredPrimitiveAndPrefixDigestsEnforced": True,
            "programByteCap": 67108864,
            "wordOperationCap": 500000,
            "wordFanoutCap": 32000,
            "expandedGateCap": 1100000000,
            "productionHostileCases": 27,
            "validProgramBoundaryControls": 1,
            "singleGsvSessionAcrossChildren": True,
            "usesPinnedGsvChildCircuitAndCreditsApi": True,
            "labelReleaseAndNoSkippedAndsAsserted": True,
            "linearBitLayout": "0=false, 1=true, 2..129=input bits, 130+=XOR gate outputs",
            "matrixEqualityBit": 65993,
            "combinedAcceptanceBit": 65994,
            "priorAcceptanceBitPreserved": 0,
            "matrixRhsStartBit": 65995,
            "connectedOutputBits": 66123,
        },
        "ledger": {"priorBytes": 1074099120, "matrixProductsPreserved": 31575, "addedEqualityAnds": 127, "addedConnectorAnds": 1, "addedBytes": 2048, "conditionalFullBytes": 1074101168},
        "preservedV43Bundle": {"sha256": old_bundle["sha256"], "memberCount": old_bundle["member_count"], "allMembersRehashed": True},
        "futureOuterTableReduction": {"applied": False, "currentProducts": 62, "sparseProducts": 46, "savedProducts": 16, "coordinateOrderWithinRr2To7": order, "prospectiveTotalMatrixProducts": 31559, "scope": "Same active outer equality weights under a different public coordinate expansion order. Current V44 keeps the archived 62-product rank schedule."},
        "limitations": [
            "Standalone equality accepts a supplied target recomputed for changed matrix inputs. Connected V43 output wires provide the required derivation of those inputs.",
            "Packet words83..91 remain unused by this ordinary check. Their role in other verifier routes creates no additional matrix predicate here.",
            "The source audit establishes a fixed matrix statement. Remaining ring-switch, merged and assist endpoint checks are separate obligations.",
            "Actual garbling, measured label storage and elapsed resources have dedicated execution receipts. This source audit records the checked program and runner contract.",
        ],
    }


if __name__ == "__main__":
    assert len(sys.argv) == 2, "usage: source_audit_v44.py PINNED_FLOCK_CHECKOUT"
    print(json.dumps(audit(Path(sys.argv[1])), indent=2))
