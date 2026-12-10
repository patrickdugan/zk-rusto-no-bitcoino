#!/usr/bin/env python3
"""Reproduce the V44 ordinary-matrix replacement in the component ledger.

Usage: python ledger_v44.py [PINNED_FLOCK_CHECKOUT]
The optional checkout verifies pinned upstream source objects. Both modes
emit the same receipt. Actual garbling measurements have a separate receipt.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import ledger_v43

HERE = Path(__file__).resolve().parent
UPSTREAM = "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
NATIVE_SOURCES = {
    "crates/flock-core/src/lincheck/union.rs": "3577ca4d441313423e6c8f4319243cbd7a91d3ddbe5840450dc8164b1f71f5f2",
    "crates/flock-core/src/lincheck.rs": "d65d022407f08e538eb64e1b6325147ad8031f43aad3396178c82acdee873957",
    "crates/flock-field/src/gf2_128.rs": "78f6b98e447969f2c1f80bb9aac7b49dd382595202fca477d80f68545b231246",
}


def read(name):
    return json.loads((HERE / name).read_text())


def digest(name):
    return hashlib.sha256((HERE / name).read_bytes()).hexdigest()


def audit(upstream=None):
    prior = ledger_v43.audit(upstream)
    assert prior == read("ledger_v43_receipt.json")
    assert prior["conditionalFullLedgerBytes"] == 1074099120
    if upstream is not None:
        source = {}
        for path, expected in NATIVE_SOURCES.items():
            raw = subprocess.check_output(["git", "-C", upstream, "show", f"{UPSTREAM}:{path}"])
            assert hashlib.sha256(raw).hexdigest() == expected, path
            source[path] = raw.decode()
        ordinary = source["crates/flock-core/src/lincheck/union.rs"].split("    pub fn check(\n", 1)[1]
        ordinary = ordinary.split("\n}\n", 1)[0]
        assert "Some(self.alpha)" in ordinary
        assert "self.z_skip.weights(k_skip)" in ordinary
        assert "comb[col] += *beta;" in ordinary
        assert "union_comb_partial(registry, &combs, &self.rr, k_skip)" in ordinary
        assert "inner_product(&comb_partial, &self.z_partial)" in ordinary
        assert "self.target != inner_product(&comb_partial, &self.z_partial)" in ordinary
        assert "self.pin_point" not in ordinary and "self.pin_evals" not in ordinary

    controls = read("matrix_controls_v44_receipt.json")
    assert controls["schema"] == "pqgc01b-matrix-controls/v44"
    program = controls["program"]
    plans = controls["plans"]
    counts = program["opcodeCounts"]
    assert counts == {"xor": 167204, "multiply": 31575, "linear": 6, "constant": 54}
    assert program["programSha256"] == "0f2206c6b6a86360848d158052c1ff1d53a9cd3d8d9bfa9c5599b972bc51ea01"
    assert program["programBytes"] == 3477253 and program["canonicalRegenerationMatched"]
    assert program["usedInputWords"] == list(range(83)) + [92]
    assert program["ignoredInputWords"] == list(range(83, 92))
    assert len(program["nativeCaseParity"]) == 21 and program["linearBasisChecks"] == 768
    assert controls["native"]["combWordChecks"] == 1408
    assert controls["native"]["ignoredWordInvarianceCases"] == 9
    for key, expected in (("phi8Weights", 62), ("rowTensor", 11801), ("rankBody", 19712), ("total", 31575)):
        assert plans["fieldProducts"][key] == expected
    assert plans["tensor"]["prefixMask"] == 248
    assert plans["tensor"]["remainingOrder"] == [1, 2, 0]
    assert plans["rank"]["pinCoefficientIndex"] == 373

    # The inherited V20 total consists of field primitives and hash ANDs.
    # Later predicate additions are identified in ledger_v42's full lineage.
    # V43 retained only the matrix product charge and marked equality extra.
    profile = (HERE / "native_profile_v20.rs").read_text()
    assert "remaining_base*675+ext_generic*1443+ext_scalar*1350+mul.invs*1057" in profile
    assert "16*(reweighted_ext_ands+hash_ands)" in profile
    old = prior["unchangedMatrixCharge"]
    old_products = old["nativeProducts"]
    removed = old["conditionalAnds"]
    assert old_products == counts["multiply"] == 31575
    assert removed == old_products * 675 == 21313125
    assert "equality" in old["resourceEstimateScope"] and "additional" in old["resourceEstimateScope"]
    equality_ands = 127
    connector_ands = 1
    added = counts["multiply"] * 675 + equality_ands
    gates = counts["multiply"] * 24024 + counts["xor"] * 128 + program["linearGates"] + 383
    assert program["linearGates"] == 18461
    assert added == program["standaloneAnds"] == 21313252
    assert gates == program["standaloneGates"] == 779978756
    delta_ands = added + connector_ands - removed
    delta_bytes = 16 * delta_ands
    result = prior["conditionalFullLedgerBytes"] + delta_bytes
    assert (delta_ands, delta_bytes, result) == (128, 2048, 1074101168)

    prefix = read("connected_lincheck_v43_receipt.json")["circuit"]
    assert (prefix["gates"], prefix["ands"]) == (40837988, 5152946)
    assert program["connectedGates"] == prefix["gates"] + gates + 1 == 820816745
    assert program["connectedAnds"] == prefix["ands"] + added + 1 == 26466199
    assert program["connectedCiphertextBytes"] == 16 * program["connectedAnds"] == 423459184

    sources = ["ledger_v43.py", "native_profile_v20.rs", "matrix_program_v44.mjs", "matrix_controls_v44.mjs", "rank_contract.rs", "tensor_contract.rs"]
    return {
        "schema": "pqgc01b-ledger-replacement/v44",
        "upstream": UPSTREAM,
        "unitCiphertextBytesPerAnd": 16,
        "priorConditionalBytes": prior["conditionalFullLedgerBytes"],
        "removedMatrixProducts": old_products,
        "removedMatrixProductAnds": removed,
        "addedExactMatrixProducts": counts["multiply"],
        "addedExactMatrixAnds": added,
        "priorMatrixEqualityAnds": 0,
        "addedEqualityAnds": equality_ands,
        "addedConnectorAnds": connector_ands,
        "netAdditionalAnds": delta_ands,
        "netAdditionalBytes": delta_bytes,
        "conditionalFullLedgerBytes": result,
        "replacement": [
            {"component": "Matrix field products", "oldAnds": removed, "newAnds": removed},
            {"component": "Matrix RHS equals target", "oldAnds": 0, "newAnds": equality_ands},
            {"component": "Prior acceptance and matrix equality", "oldAnds": 0, "newAnds": connector_ands},
        ],
        "matrixProductCount": plans["fieldProducts"],
        "programExpansion": {
            "programSha256": program["programSha256"],
            "programBytes": program["programBytes"],
            "operations": program["operations"],
            "opcodeCounts": counts,
            "linearGates": program["linearGates"],
            "equalityGates": 383,
            "standaloneGates": gates,
            "standaloneAnds": added,
            "standaloneCiphertextBytes": 16 * added,
            "connectedGates": program["connectedGates"],
            "connectedAnds": program["connectedAnds"],
            "connectedCiphertextBytes": program["connectedCiphertextBytes"],
            "scope": "Exact expansion of the registered word program using the 24,024-gate, 675-AND multiplier. Actual garbling and bounded-memory execution have a separate receipt.",
        },
        "acceptance": {
            "newArithmeticPredicates": 1,
            "predicate": "ordinary matrix RHS equals packet word 92",
            "connectedBitZero": "Preserved V43 acceptance",
            "matrixEqualityBit": 65993,
            "combinedAcceptanceBit": 65994,
            "combinedAcceptance": "V43 acceptance AND matrix equality",
            "connectedOutputBits": 66123,
            "packetWords": 93,
            "nativeReadWords": 84,
            "ignoredPacketWords": list(range(83, 92)),
            "newExternalInputBits": 0,
        },
        "priorLedgerReceiptSha256": digest("ledger_v43_receipt.json"),
        "controlsReceiptSha256": digest("matrix_controls_v44_receipt.json"),
        "nativeSourceSha256": NATIVE_SOURCES,
        "localSourceSha256": {name: digest(name) for name in sources},
        "assertions": {
            "v20ThroughV43LineageVerified": True,
            "matrixProductChargeReplacedOnce": True,
            "priorLedgerContainsNoMatrixEqualityCharge": True,
            "equalityAndConnectorAddedOnce": True,
            "programCountsIndependentlyVerified": True,
            "allNativeMatrixCasesMatched": True,
            "ignoredPacketWordInvariancePreserved": True,
        },
        "scope": "Conditional full component ledger for fixed Slim/chain rank256. V44 retains the matrix product charge and adds its equality plus acceptance conjunction. Ring-switch, merged and assist endpoint obligations remain separately scoped.",
    }


if __name__ == "__main__":
    assert len(sys.argv) <= 2, "usage: ledger_v44.py [PINNED_FLOCK_CHECKOUT]"
    print(json.dumps(audit(sys.argv[1] if len(sys.argv) == 2 else None), indent=2))
