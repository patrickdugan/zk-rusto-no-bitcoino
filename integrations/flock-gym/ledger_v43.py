#!/usr/bin/env python3
"""Reproduce the V43 lincheck replacement within the full component ledger.

Usage: python ledger_v43.py [PINNED_FLOCK_CHECKOUT]
The optional checkout also verifies the pinned upstream source objects.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import ledger_v42

HERE = Path(__file__).resolve().parent
UPSTREAM = "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
UNION_SOURCE = "crates/flock-core/src/lincheck/union.rs"
UNION_SHA256 = "3577ca4d441313423e6c8f4319243cbd7a91d3ddbe5840450dc8164b1f71f5f2"


def read(name):
    return json.loads((HERE / name).read_text())


def digest(name):
    return hashlib.sha256((HERE / name).read_bytes()).hexdigest()


def audit(upstream=None):
    prior = ledger_v42.audit(upstream)
    assert prior == read("ledger_v42_receipt.json")
    assert prior["conditionalFullLedgerBytes"] == 1074876720
    if upstream is not None:
        raw = subprocess.check_output(["git", "-C", upstream, "show", f"{UPSTREAM}:{UNION_SOURCE}"])
        assert hashlib.sha256(raw).hexdigest() == UNION_SHA256
        source = raw.decode()
        assert "let mut target = alpha * v_a + v_b;" in source
        assert "target += beta * eps;" in source
        assert "running = einf * r * r + c1 * r + e0;" in source
        assert "let w = inner_product(&lambda, &proof.z_partial);" in source

    old = prior["legacySourceCount"]
    native = ledger_v42.selected(read("native_v20_receipt.json")["rows"])
    old_target = 2
    old_rounds = 8 * 3
    old_weights = (1 << 6) - 2
    old_inner_product = 1 << 6
    old_products = old_target + old_rounds + old_weights + old_inner_product
    assert old_products == old["unchangedLincheckProducts"] == 152
    assert old["rawZerocheckProducts"] + old_products == native["piop_native_muls"] == 5480
    instrument = (HERE / "instrument_v3.py").read_text()
    assert "return pqgc_weights(k_skip, F128::ZERO, z);" in instrument
    weights = (HERE / "interpolation.rs").read_text()
    assert "let hi = if root { t } else { w * t };" in weights
    assert "pqgc_fill(d, a, z, F128::ONE, true, &mut out);" in weights

    arithmetic = read("lincheck_v43_receipt.json")["circuit"]
    connected = read("connected_lincheck_v43_receipt.json")["circuit"]
    old_connected = read("connected_zerocheck_v42_receipt.json")["circuit"]
    assert arithmetic["inputs"] == 16256 and arithmetic["outputs"] == 20864
    assert arithmetic["initialProducts"] == 1
    assert arithmetic["roundProducts"] == 16
    assert arithmetic["interpolationProducts"] == 63
    assert arithmetic["primitiveProducts"] == 80
    assert arithmetic["ands"] == 80 * 675 == 54000
    assert arithmetic["arithmeticAcceptanceBits"] == 0
    assert arithmetic["matrixAssertionWords"] == 93 and arithmetic["matrixDischargePending"] is True
    assert connected["inputs"] == old_connected["inputs"] == 165952
    assert connected["outputs"] == old_connected["outputs"] + arithmetic["outputs"] == 65993
    assert connected["ands"] - old_connected["ands"] == arithmetic["ands"]
    assert connected["gates"] - old_connected["gates"] == arithmetic["gates"]
    assert connected["conjunctionAnds"] == 0 and connected["newExternalInputBits"] == 0
    assert connected["sharedProofBits"] == 80 * 128
    assert connected["derivedZerocheckClaimBits"] == 36 * 128 and connected["derivedChallengeBits"] == 11 * 128
    assert connected["matrixAssertionWords"] == 93 and connected["matrixDischargePending"] is True

    removed = old_products * 675
    added = arithmetic["ands"]
    saving_ands = removed - added
    saving_bytes = 16 * saving_ands
    result = prior["conditionalFullLedgerBytes"] - saving_bytes
    assert (removed, added, saving_ands, saving_bytes, result) == (102600, 54000, 48600, 777600, 1074099120)
    rows = [
        {"component": "Initial target with full-count pin", "oldProducts": 2, "newProducts": 1},
        {"component": "Eight quadratic round updates", "oldProducts": 24, "newProducts": 16},
        {"component": "Phi8 interpolation of partial vector", "oldProducts": 126, "newProducts": 63},
    ]
    assert sum(r["oldProducts"] for r in rows) == old_products
    assert sum(r["newProducts"] for r in rows) == arithmetic["primitiveProducts"]
    for row in rows:
        row["oldAnds"] = row["oldProducts"] * 675
        row["newAnds"] = row["newProducts"] * 675

    rank = next(x for x in read("matrix_rank_receipt.json")["plans"] if x["width"] == 256)
    dag = read("matrix_balanced_receipt.json")["balanced"]
    assert native["matrix_discharge_native_muls"] == 62 + 11801 + rank["body_products"] == 31575
    assert rank["body_products"] == 19712
    assert dag["bit_xors"] == 11276160 and rank["coefficient_bit_xors"] == 6629120
    primitive_gates = native["matrix_discharge_native_muls"] * 24024
    matrix_floor = primitive_gates + dag["bit_xors"] + rank["coefficient_bit_xors"]
    assert matrix_floor == 776463080
    sources = ["ledger_v42.py", "instrument_v3.py", "interpolation.rs", "lincheck_v43.mjs", "connect_lincheck_v43.mjs"]
    return {
        "schema": "pqgc01b-ledger-replacement/v43",
        "upstream": UPSTREAM,
        "unitCiphertextBytesPerAnd": 16,
        "priorConditionalBytes": prior["conditionalFullLedgerBytes"],
        "removedLincheckProducts": old_products,
        "removedLincheckAnds": removed,
        "addedExactLincheckProducts": 80,
        "addedExactLincheckAnds": added,
        "addedConnectorAnds": 0,
        "netReductionAnds": saving_ands,
        "netReductionBytes": saving_bytes,
        "conditionalFullLedgerBytes": result,
        "replacement": rows,
        "legacyPiopConservation": {
            "zerocheckRawProducts": old["rawZerocheckProducts"],
            "lincheckRawProducts": old_products,
            "conservedRawPiopProducts": old["rawZerocheckProducts"] + old_products,
            "archivedRawPiopProducts": native["piop_native_muls"],
        },
        "unchangedMatrixCharge": {
            "nativeProducts": 31575,
            "phi8WeightProducts": 62,
            "rowTensorProducts": 11801,
            "rankContractionProducts": 19712,
            "conditionalAnds": 31575 * 675,
            "balancedDagBitXors": dag["bit_xors"],
            "rankCoefficientBitXors": rank["coefficient_bit_xors"],
            "minimumGatesUsingCurrentPrimitives": matrix_floor,
            "minimumGateRecordBytesUsingCurrentPrimitives": matrix_floor * 12,
            "resourceEstimateScope": "Current 24,024-gate multiplication primitive plus archived transpose and coefficient XOR schedules. Tensor additions, contraction sums, equality, and connected transcript are additional.",
        },
        "acceptance": {
            "newArithmeticPredicates": 0,
            "connectedBitZero": "Existing V42 acceptance",
            "matrixAssertionWords": 93,
            "matrixDischargePending": True,
        },
        "priorLedgerReceiptSha256": digest("ledger_v42_receipt.json"),
        "nativeSourceSha256": {UNION_SOURCE: UNION_SHA256},
        "localSourceSha256": {name: digest(name) for name in sources},
        "assertions": {
            "v20ThroughV42LineageVerified": True,
            "rawPiopProductsConserved": True,
            "oldLincheckChargeReplacedOnce": True,
            "matrixChargePreserved": True,
            "currentPhysicalCountsVerified": True,
            "externalInputWidthUnchanged": True,
            "acceptancePredicateUnchanged": True,
        },
        "scope": "Conditional full component ledger for fixed Slim/chain rank256. V43 replaces the succinct lincheck computation and exports the scalar inputs needed by the ordinary native matrix check. Matrix discharge, ring-switch, merged and assist endpoint checks remain separately scoped.",
    }


if __name__ == "__main__":
    assert len(sys.argv) <= 2, "usage: ledger_v43.py [PINNED_FLOCK_CHECKOUT]"
    print(json.dumps(audit(sys.argv[1] if len(sys.argv) == 2 else None), indent=2))
