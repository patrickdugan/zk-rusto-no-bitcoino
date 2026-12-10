#!/usr/bin/env python3
"""Reproduce the V42 replacement inside the inherited conditional full ledger.

Usage: python ledger_v42.py [PINNED_FLOCK_CHECKOUT]
The optional checkout additionally verifies the audited upstream source objects.
The JSON output is identical with and without that extra source verification.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
UPSTREAM = "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
NATIVE_SOURCES = {
    "crates/flock-core/src/zerocheck.rs": "c9d23367b3769898f90e7dc7d8d8de63990baca98ee8f739b4af10238ab019cb",
    "crates/flock-core/src/zerocheck/multilinear.rs": "89e2cd63331d53d68c623ec25222a0111f46c2eba203ba8efbb7a5694b387b89",
    "crates/flock-core/src/zerocheck/univariate_skip_optimized.rs": "68d92106a52be64d91ec8874e6a74d034643f8a2813bc4b683e248e346008e51",
    "crates/flock-core/src/lincheck/union.rs": "3577ca4d441313423e6c8f4319243cbd7a91d3ddbe5840450dc8164b1f71f5f2",
    "crates/flock-field/src/gf2_128.rs": "78f6b98e447969f2c1f80bb9aac7b49dd382595202fca477d80f68545b231246",
}


def read(name):
    return json.loads((HERE / name).read_text())


def selected(rows):
    hits = [r for r in rows if (r.get("profile"), r.get("transcript"), r.get("arithmetic")) == ("slim", "chain", "rank256")]
    assert len(hits) == 1
    return hits[0]


def audit(upstream=None):
    if upstream is not None:
        head = subprocess.check_output(["git", "-C", upstream, "rev-parse", "HEAD"], text=True).strip()
        assert head == UPSTREAM
        for path, digest in NATIVE_SOURCES.items():
            raw = subprocess.check_output(["git", "-C", upstream, "show", f"{UPSTREAM}:{path}"])
            assert hashlib.sha256(raw).hexdigest() == digest, path

    v20 = read("native_v20_receipt.json")
    v23 = read("native_v23_hash_receipt.json")
    v26 = read("native_v26_receipt.json")
    n = selected(v20["rows"])
    h = selected(v23["comparison"]["rows"])
    top = selected(v26["comparison"]["rows"])
    for receipt in (v20, v23, v26):
        assert receipt["conclusion"] == receipt["file_log_audit"] == "success"
        for r in receipt["rows"]:
            if r["profile"] == "slim" and r["transcript"] == "chain":
                assert r["f128_inv_calls"] == 20 and r["piop_native_muls"] == 5480

    profile = (HERE / "native_profile_v20.rs").read_text()
    assert "remaining_base*675+ext_generic*1443+ext_scalar*1350+mul.invs*1057" in profile
    assert "PQGC_INTERPOLATION.store(true, Relaxed)" in profile
    assert profile.index("pqgc_warm_interpolation();") < profile.index("op_count::reset();")
    interpolation = (HERE / "instrument_v3.py").read_text()
    assert "return pqgc_eval(k_skip, PHI_8_TABLE[ell], z, values);" in interpolation
    assert "return pqgc_linear(k_skip, z) * pqgc_eval(k_skip, PHI_8_TABLE[ell], z, values_on_lambda);" in interpolation
    hash_audit = (HERE / "hash_shape_audit.mjs").read_text()
    assert "base-16*savings+16*(6750-1057)*r.f128_inv_calls" in hash_audit
    top_audit = (HERE / "compare_top_share_v26.py").read_text()
    assert 'earlier=prior[k]["conditional_deterministic_inverse_proxy_bytes"]' in top_audit

    base_products = n["remaining_base_products"]
    assert base_products == 46064
    weighted = base_products * 675 + n["extension_generic_calls"] * 1443 + n["extension_scalar_calls"] * 1350 + n["f128_inv_calls"] * 1057
    base = 16 * (weighted + n["hash_and_proxy"])
    assert base == n["conditional_extension_proxy_bytes_16"] == h["conditional_v20_proxy_bytes"] == 1147714528
    lineage = [{"stage": "V20 field/extension estimate with totalized reciprocal witnesses", "bytes": base}]

    def change(stage, delta, expected):
        value = lineage[-1]["bytes"] + delta
        assert value == expected, stage
        lineage.append({"stage": stage, "deltaBytes": delta, "bytes": value})

    change("V23 specialized hash shapes", -16 * h["hash_and_savings"], h["conditional_specialized_proxy_bytes"])
    inverse_premium = 16 * 20 * (6750 - 1057)
    change("V23 deterministic inverse branch selected by V26", inverse_premium, h["conditional_deterministic_inverse_proxy_bytes"])
    assert lineage[-1]["bytes"] == top["prior_conditional_deterministic_inverse_proxy_bytes"] == 1137766384
    cap = read("cap_endpoints_v25_receipt.json")["totals"]["slim"]["explicit_cap_path_overhead_bytes_16"]
    change("V25 explicit cap/path predicates", cap, top["conditional_proxy_plus_explicit_cap_path_bytes"])
    change("V26 shared top parent hashes", -top["candidate_ciphertext_savings_bytes_16"], top["conditional_candidate_proxy_bytes"])
    restricted = sum(r["table_savings_bytes_16"] for r in read("restricted_query_v28_receipt.json")["rows"] if r["profile"] == "slim")
    batch = read("prefix_batch_v29_receipt.json")["totals"]["slim"]
    change("V28 restricted query products", -restricted, batch["prior_conditional_bytes"])
    change("V29 shared prefix products", -batch["conditional_table_savings_bytes"], batch["conditional_candidate_bytes"])
    v31 = read("native_v31_garble_receipt.json")["comparison"]["conditional_candidate_bytes"]["slim"]
    change("V31 uniform ANF selector correction", 608 * 16, v31)
    v32 = read("native_v32_native_receipt.json")["comparison"]
    change("V32 complete induced residual", -v32["totals"]["additional_saving_bytes"], v32["conditional_candidate_bytes"])
    tail = read("final_tail_source_ledger_v33.json")
    assert lineage[-1]["bytes"] == tail["prior_conditional_bytes"]
    change("V33 final residual arithmetic", -tail["conditional_additional_saving_bytes"], tail["prospective_conditional_bytes"])
    v34 = read("original_basis_v34_receipt.json")["ledger"]
    assert lineage[-1]["bytes"] == v34["verified_v33_bytes"]
    change("V34 original basis; V35 preserves this budget", -v34["saving"], v34["prospective_v34_bytes"])
    for filename, stage in [("running_claim_v36_receipt.json", "V36 running claim"), ("enforced_sum_v37_receipt.json", "V37 enforced sum")]:
        entry = read(filename)["ledger"]
        assert lineage[-1]["bytes"] == entry["prior"]
        change(stage, -entry["saving"], entry["prospective"])
    for filename, stage, key in [("merkle_binding_v38_receipt.json", "V38 Merkle conjunction", "additionalConjunctionBytes"), ("inner_transcript_v39_receipt.json", "V39 transcript/target predicates", "extraBytes"), ("merged_transcript_v40_receipt.json", "V40 transcript predicates", "extraBytes"), ("full_transcript_v41_receipt.json", "V41 transcript predicates", "extraBytes")]:
        entry = read(filename)["ledger"]
        assert lineage[-1]["bytes"] == entry["prior"]
        change(stage, entry[key], entry["prospective"])
    prior = lineage[-1]["bytes"]
    assert prior == 1077187136

    # Legacy V3 interpolation is already the 63-product Lambda evaluation and
    # 64-product combined evaluation. Native medium challenges execute four
    # constant ratios. Every round executes two g0 products and four updates.
    old_interpolation = 63 + 64
    old_friendly_setup = 4
    old_rounds = 16 * (2 + 4)
    old_final_product = 1
    old_noninverse = old_interpolation + old_friendly_setup + old_rounds + old_final_product
    old_inverses = 4 + 16
    native_inverse_products = 1 + 2 * 127
    old_raw = old_noninverse + old_inverses * native_inverse_products
    # Full utilization makes the pin-prefix sum one. Lincheck retains one
    # alpha product, one beta product, eight three-product rounds, 62 products
    # for Phi8 weights, and a 64-product inner product.
    lincheck_raw = 2 + 8 * 3 + 62 + 64
    assert old_noninverse == 228 and old_inverses == n["f128_inv_calls"] == 20
    assert old_raw == 5328 and lincheck_raw == 152 and old_raw + lincheck_raw == n["piop_native_muls"] == 5480
    assert n["f128_mul_calls_including_inv"] - n["f128_mul_calls_excluding_inv"] == old_inverses * native_inverse_products == 5100
    old_charge = old_noninverse * 675 + old_inverses * 6750
    assert old_charge == 288900

    arithmetic = read("zerocheck_v42_receipt.json")["circuit"]
    connected = read("connected_zerocheck_v42_receipt.json")["circuit"]
    inverse = read("batch_inverse_v42_receipt.json")
    assert arithmetic["interpolationProducts"] == 127 and arithmetic["roundProducts"] == 51
    assert arithmetic["batchProducts"] == inverse["registered_products"] == 24
    assert arithmetic["inverseCalls"] == 1 and arithmetic["inverseAnds"] == 6750
    assert arithmetic["zeroDetectionAnds"] == 9 * 127 == 1143
    assert inverse["total_ands"] == 24 * 675 + 6750 + 1143 == 24093
    assert arithmetic["primitiveProducts"] == 202 and arithmetic["equalityAnds"] == 254 and arithmetic["conjunctionAnds"] == 1
    assert arithmetic["ands"] == 178 * 675 + inverse["total_ands"] + 255 == 144498
    assert connected["zerocheckAnds"] == arithmetic["ands"] and connected["conjunctionAnds"] == 1
    assert connected["ands"] - read("full_transcript_v41_receipt.json")["circuit"]["ands"] == 144499
    new_charge = arithmetic["ands"] + connected["conjunctionAnds"]
    reduction = 16 * (old_charge - new_charge)
    change("V42 replaces the charged zerocheck block", -reduction, 1074876720)

    rows = [
        {"component": "Phi8 interpolation", "oldAnds": 127 * 675, "newAnds": 127 * 675},
        {"component": "Friendly medium ratio products", "oldAnds": 4 * 675, "newAnds": 0},
        {"component": "Sixteen round products", "oldAnds": 96 * 675, "newAnds": 50 * 675},
        {"component": "Final A times B", "oldAnds": 675, "newAnds": 675},
        {"component": "Twenty charged deterministic inverses replaced by one zero-safe batch of nine", "oldAnds": 20 * 6750, "newAnds": 24093},
        {"component": "Two field equalities and two acceptance conjunctions", "oldAnds": 0, "newAnds": 256},
    ]
    assert sum(r["oldAnds"] for r in rows) == old_charge and sum(r["newAnds"] for r in rows) == new_charge
    local_sources = ["native_profile_v20.rs", "instrument_v3.py", "interpolation.rs", "hash_shape_audit.mjs", "compare_top_share_v26.py"]
    return {"schema": "pqgc01b-ledger-replacement/v42", "upstream": UPSTREAM, "unitCiphertextBytesPerAnd": 16,
            "priorConditionalBytes": prior, "removedZerocheckAnds": old_charge, "addedExactArithmeticAnds": arithmetic["ands"], "addedConnectorAnds": 1,
            "localConnectedDeltaAnds": new_charge, "localConnectedDeltaBytes": 16 * new_charge, "netReductionAnds": old_charge - new_charge,
            "netReductionBytes": reduction, "conditionalFullLedgerBytes": lineage[-1]["bytes"], "replacement": rows,
            "legacySourceCount": {"interpolationProducts": 127, "friendlyMediumProducts": 4, "roundProducts": 96, "finalProduct": 1,
                "noninverseProducts": 228, "friendlyMediumInverses": 4, "friendlyRoundInverses": 7, "outerRoundInverses": 9, "totalInverses": 20,
                "nativeProductsPerInverse": 255, "nativeInverseProducts": 5100, "rawZerocheckProducts": 5328, "unchangedLincheckProducts": 152,
                "conservedRawPiopProducts": 5480, "archivedRawPiopProducts": n["piop_native_muls"], "remainingUnreplacedNativeInverseCharges": 0},
            "inverseBranch": {"v20TotalizedWitnessAndsEach": 1057, "v23DeterministicAndsEach": 6750, "v23DeterministicPremiumBytes": inverse_premium,
                "selectedBy": "compare_top_share_v26.py: prior conditional_deterministic_inverse_proxy_bytes", "v26DeterministicPriorBytes": 1137766384},
            "lineage": lineage, "nativeSourceSha256": NATIVE_SOURCES,
            "localSourceSha256": {p: hashlib.sha256((HERE / p).read_bytes()).hexdigest() for p in local_sources},
            "assertions": {"priorLineageVerified": True, "rawPiopProductSubtotalConserved": True, "allTwentyInversesAttributedToZerocheck": True,
                "oldInterpolationChargeRetainedOnce": True, "oldZerocheckChargeRemovedBeforeReplacement": True, "currentCircuitCountsVerified": True},
            "scope": "Conditional full component ledger for fixed Slim/chain rank256. V42 replaces the previously charged zerocheck products and deterministic inverses. Lincheck, matrix, ring-switch, merged and assist charges remain. The complete verifier has not been garbled."}


if __name__ == "__main__":
    assert len(sys.argv) <= 2, "usage: ledger_v42.py [PINNED_FLOCK_CHECKOUT]"
    print(json.dumps(audit(sys.argv[1] if len(sys.argv) == 2 else None), indent=2))
