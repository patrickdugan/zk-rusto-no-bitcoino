#!/usr/bin/env python3
"""Independent structural audit of public TRACE-06F receipts."""
import argparse
import json
from pathlib import Path

def require(ok, msg):
    if not ok:
        raise AssertionError(msg)

def audit(r, rss):
    require(r["schema"] == "whir-trace06f/conditional-window/v1", "schema")
    require(r["network"] == "regtest" and "31.1" in r["bitcoin_core"], "network/version")
    require(r["accept_delay_blocks"] == 4 and r["conditional_timing_tested"], "frozen delay")
    for k in ("trustless_funded_verdict_binding", "malicious_garbler_qualified",
              "ciphertext_availability_guaranteed", "lazy_terminal_garbling_qualified",
              "cryptographic_seeded_input_security_qualified", "pq_qualified", "production_ready"):
        require(r[k] is False, k)
    require(r["incorrect_awards_broadcast"] == 0, "incorrect awards")
    expected = {"early_reject_reorg": False, "honest_maturity": True,
                "late_challenge_race": False, "missing_ciphertext": False}
    require(len(r["cases"]) == 4, "case count")
    cases = {c["case"]: c for c in r["cases"]}
    require(set(cases) == set(expected), "coverage")
    for k in ("scope", "offer_sha256", "ciphertext_sha256"):
        require(len({c[k] for c in r["cases"]}) == 4, "fresh " + k)
    for name, valid in expected.items():
        c = cases[name]
        h = c["release_height"]
        ev = c["evaluation"]
        require(c["reference_valid"] is valid and ev["verdict_valid"] is valid, "verdict")
        require(c["case_id"] == ("shard0_cpu-0" if valid else "shard0_cpu-32"), "manifest case")
        require(ev["case_id"] == c["case_id"], "evaluator case")
        require(c["seed_bytes"] == 32 and c["ciphertext_bytes"] ==
                (164691888 if valid else 132399392), "payload dimensions")
        require(ev["offer_sha256"] == c["offer_sha256"] and
                ev["ciphertext_bytes"] == c["ciphertext_bytes"], "evaluator binding")
        require(ev["actual_output_commitment_match"] and ev["separate_process"] and
                ev["same_uid_isolation_only"] and not ev["private_path_supplied"], "role")
        require(ev["negative_public_checks"] == 8, "public controls")
        require(c["first_immature"]["tip"] == h and not c["first_immature"]["allowed"], "early")
        require("non-bip68-final" in c["first_immature"]["reason"].lower(), "early reason")
        require(c["immediate_reject_capability"], "reject availability in fixture")
        if name != "early_reject_reorg":
            require(c["last_immature"]["tip"] == h + 2 and not c["last_immature"]["allowed"], "boundary")
            require("non-bip68-final" in c["last_immature"]["reason"].lower(), "boundary reason")
            require(c["maturity"] == {"tip": h+3, "next_height": h+4, "allowed": True}, "maturity")
        txs = c["transactions"]
        require(len(txs) == 4 and len({t["txid"] for t in txs}) == 4, "route count")
        require(txs[2]["name"] == "seed_release" and txs[2]["block_height"] == h, "release")
        require(txs[-1]["block_height"] == h + (1 if name == "early_reject_reorg" else 4), "terminal height")
        require(c["confirmed_terminal_parent_match"] and c["payout_sats"] == 247600 and
                c["payout_recipient"] == ("operator" if valid else "challenger"), "award")
        require(c["presignatures"] == 6 and c["total_vbytes"] == sum(t["vsize_vbytes"] for t in txs), "cost")
    early = cases["early_reject_reorg"]["reorg"]
    require(early["reopened_confirmed_utxo"] and early["same_reject_reconfirmed"] and
            early["post_maturity_reclaim_rejected"], "reorg")
    require(early["original_block"] != early["replacement_block"], "replacement")
    require(cases["late_challenge_race"]["both_mature_spends_separately_admissible"], "race")
    require(cases["honest_maturity"]["both_mature_spends_separately_admissible"], "capability control")
    missing = cases["missing_ciphertext"]
    require(missing["known_false_reclaim_admissible_without_public_ciphertext"], "DA canary")
    m = missing["missing_data"]
    require(m["returncode"] != 0 and m["missing_file_failure"] and not m["label_emitted"] and
            not m["receipt_emitted"], "missing data")
    rejects = {x["case"] for x in r["hostile_rejections"]}
    expected_rejects = set()
    for name in expected:
        expected_rejects.update(name + ":" + k for k in ("early_timeout","wrong_seed",
                             "wrong_party","changed_payout","spent_replay"))
        if name != "early_reject_reorg":
            expected_rejects.update(name + ":" + k for k in ("cross_scope_seed","wrong_branch_label",
                                    "cross_scope_label","cross_scope_presignature"))
    expected_rejects.add("early_reject_reorg:spent_parent_after_maturity")
    require(rejects == expected_rejects and len(r["hostile_rejections"]) == len(rejects), "hostile controls")
    require(rss["samples"] > 0 and rss["breach_reason"] is None and
            rss["peak_aggregate_tree_rss_mib"] <= 6144, "RSS guard")
    return {"audited_real_instances": 4, "hostile_rejections": len(rejects),
            "independent_public_mutations": 32, "challenge_window_blocks": 4,
            "observed_conditional_timing_only": True, "peak_aggregate_tree_rss_mib": rss["peak_aggregate_tree_rss_mib"]}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("receipt", type=Path)
    p.add_argument("watchdog", type=Path)
    a = p.parse_args()
    print(json.dumps(audit(json.loads(a.receipt.read_text()), json.loads(a.watchdog.read_text())), sort_keys=True))

if __name__ == "__main__":
    main()
