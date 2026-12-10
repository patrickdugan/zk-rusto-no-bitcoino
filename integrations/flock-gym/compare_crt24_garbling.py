#!/usr/bin/env python3
"""Strict actual garbling comparison of the 837-AND and 744-AND primitives."""
import hashlib
import json
import re
import sys
from pathlib import Path
from compare_garbling import audit, ARMS

ARMS["crt24"]=(24586,744)
def main():
    root=Path(sys.argv[1]);nets=Path(sys.argv[2])
    assert len(sys.argv)==3
    rows={}
    for arm in ("subfield","crt24"):
        d=root/arm
        assert (d/"run.exit").read_text().strip()=="0"
        result=audit(d/f"{arm}.json",arm)
        logged=[json.loads(x[len("PQGC_GARBLE_SUMMARY "):]) for x in (d/"run.log").read_text().splitlines() if x.startswith("PQGC_GARBLE_SUMMARY ")]
        assert logged==[result]
        raw=(nets/f"gf128_{arm}.bristol").read_bytes()
        assert hashlib.sha256(raw).hexdigest()==result["netlist_sha256"]
        for trial in result["rows"]:
            assert all(re.fullmatch(r"[0-9a-f]{64}",trial[k]) for k in ("input_sha256","expected_output_sha256"))
        rows[arm]=result
    a,b=rows["subfield"],rows["crt24"]
    assert a["netlist_sha256"]!=b["netlist_sha256"]
    assert not ({r["ciphertext_sha256"] for r in a["rows"]}&{r["ciphertext_sha256"] for r in b["rows"]})
    assert all((r["input_sha256"],r["expected_output_sha256"])==(s["input_sha256"],s["expected_output_sha256"]) for r,s in zip(a["rows"],b["rows"],strict=True))
    previous=json.loads(Path(__file__).with_name("native_v15_receipt.json").read_text())
    assert previous["conclusion"]==previous["file_log_audit"]=="success"
    v15=next(r for r in previous["rows"] if (r["profile"],r["transcript"],r["arithmetic"])==("slim","chain","rank256"))
    assert v15["conditional_subfield_table_bytes_16"]==1302177968
    products=v15["unclassified_noninv_mul_calls"]+v15["f128_inv_calls"]
    hash_ands=v15["hash_and_proxy"]
    assert products==55293 and hash_ands==35105882
    measured_proxy=16*(products*b["nonfree_gates"]+hash_ands)
    print(json.dumps({"schema":"pqgc01b-crt24-garbling-comparison/v1",
        "trials":64,"matched_input_output_digest_pairs":32,"file_log_parity":True,
        "authenticated_input_wires":64*256,"authenticated_output_wires":64*128,
        "ciphertext_bytes":{r["arm"]:r["ciphertext_bytes"] for r in rows.values()},
        "ciphertext_reduction":1-b["ciphertext_bytes"]/a["ciphertext_bytes"],
        "median_crt24_over_subfield":{k:b[k]/a[k] for k in ("median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns")},
        "peak_process_rss_bytes":{r["arm"]:r["peak_process_rss_bytes"] for r in rows.values()},
        "prior_conditional_proxy_bytes":v15["conditional_subfield_table_bytes_16"],
        "reweighted_conditional_proxy_bytes":measured_proxy,
        "scope":"Actual primitive ciphertext and matched evaluation; whole-verifier estimate reweighted from V15 native operation ledger; no full circuit or security qualification."},indent=2))
if __name__=="__main__":
    main()
