#!/usr/bin/env python3
"""Audit four actual GF128 multiplier circuits on identical synthetic inputs."""
import hashlib
import json
import re
import sys
from pathlib import Path
from compare_garbling import audit, ARMS

ARMS["crt24"]=(24586,744)
ARMS["mixed705"]=(24080,705)
ARMS["mixed675"]=(24024,675)
REGISTERED=("subfield","crt24","mixed705","mixed675")
def main():
    assert len(sys.argv)==3
    root=Path(sys.argv[1]);nets=Path(sys.argv[2])
    rows={}
    for arm in REGISTERED:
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
    baseline=rows["subfield"]
    assert len({r["netlist_sha256"] for r in rows.values()})==4
    all_ct=[t["ciphertext_sha256"] for r in rows.values() for t in r["rows"]]
    assert len(all_ct)==len(set(all_ct))==128
    for arm in REGISTERED[1:]:
        assert all((r["input_sha256"],r["expected_output_sha256"])==(s["input_sha256"],s["expected_output_sha256"]) for r,s in zip(baseline["rows"],rows[arm]["rows"],strict=True))
    previous=json.loads(Path(__file__).with_name("native_v15_receipt.json").read_text())
    assert previous["head"]=="c1ca6f06d8de7e5fdc2c14af99edad9afbdc54e6"
    assert previous["conclusion"]==previous["file_log_audit"]=="success"
    v15=next(r for r in previous["rows"] if (r["profile"],r["transcript"],r["arithmetic"])==("slim","chain","rank256"))
    assert v15["conditional_subfield_table_bytes_16"]==1302177968
    products=v15["unclassified_noninv_mul_calls"]+v15["f128_inv_calls"]
    hash_ands=v15["hash_and_proxy"]
    assert products==55293 and hash_ands==35105882
    estimates={arm:16*(products*rows[arm]["nonfree_gates"]+hash_ands) for arm in REGISTERED}
    assert estimates=={"subfield":1302177968,"crt24":1219901984,"mixed705":1185399152,"mixed675":1158858512}
    print(json.dumps({"schema":"pqgc01b-mixed675-garbling-comparison/v1",
       "trials":128,"matched_input_output_digest_pairs":96,"file_log_parity":True,
       "authenticated_input_wires":128*256,"authenticated_output_wires":128*128,
       "ciphertext_bytes":{arm:r["ciphertext_bytes"] for arm,r in rows.items()},
       "median_times_ns":{arm:{k:r[k] for k in ("median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns")} for arm,r in rows.items()},
       "peak_process_rss_bytes":{arm:r["peak_process_rss_bytes"] for arm,r in rows.items()},
       "reweighted_conditional_proxy_bytes":estimates,
       "scope":"Actual primitive ciphertexts; full-verifier estimates reweighted from V15 native ledger. Full circuit and security qualification outstanding."},indent=2))
if __name__=="__main__":
    main()
