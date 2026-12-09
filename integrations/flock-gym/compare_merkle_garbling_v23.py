#!/usr/bin/env python3
"""Audit actual fixed-depth opening garbling. Root/query binding is external."""
import hashlib
import json
import re
import sys
from pathlib import Path

PINS=("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
MUTATIONS=("honest","leaf","sibling","index","root")
FALSE_FLAGS=("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready")
def main():
    assert len(sys.argv)==3
    root,nets=map(Path,sys.argv[1:])
    expected=json.loads(Path(__file__).with_name("merkle_opening_v23_receipt.json").read_text())
    assert expected==json.loads((nets/"construction.json").read_text())
    assert [x["leaf_bytes"] for x in expected["arms"]]==[32,128]
    reports={}
    hashes=set()
    for spec in expected["arms"]:
        arm=f'merkle{spec["leaf_bytes"]}-d4'
        d=root/arm
        assert (d/"run.exit").read_text().strip()=="0"
        r=json.loads((d/f"{arm}.json").read_text())
        logged=[json.loads(l[len("PQGC_MERKLE_GARBLE_SUMMARY "):]) for l in (d/"run.log").read_text().splitlines() if l.startswith("PQGC_MERKLE_GARBLE_SUMMARY ")]
        assert logged==[r]
        assert r["schema"]=="pqgc01b-merkle-garbling/v23" and r["arm"]==arm
        assert (r["gsv_rev"],r["trace05b_rev"])==PINS and r["gate_hasher"]=="AES-CCR" and r["label_bytes"]==16
        for k in ("leaf_bytes","path_depth","input_bits","output_bits","gates"):
            assert r[k]==spec[k]
        assert r["nonfree_gates"]==spec["and_gates"] and r["ciphertext_bytes"]==spec["ciphertext_bytes_16"]==16*r["nonfree_gates"]
        assert r["trials"]==len(r["rows"])==20
        assert r["parser_negative_cases"]==6 and r["peak_process_rss_bytes"]>0
        assert all(r[k] is False for k in FALSE_FLAGS)
        assert hashlib.sha256((nets/f"{arm}.pqgcmk").read_bytes()).hexdigest()==r["netlist_sha256"]
        for i,t in enumerate(r["rows"]):
            assert t["trial"]==i and t["mutation"]==MUTATIONS[i%5]
            assert t["accept"] is (i%5==0)
            assert t["ciphertext_records"]==r["nonfree_gates"] and t["ciphertext_bytes"]==r["ciphertext_bytes"]
            assert t["authenticated_input_wires"]==r["input_bits"] and t["authenticated_output_wires"]==1
            assert t["cross_session_input_rejected"] is (i>0)
            assert t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
            assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
            for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root"):
                assert re.fullmatch(r"[0-9a-f]{64}",t[k])
            assert t["ciphertext_sha256"] not in hashes
            hashes.add(t["ciphertext_sha256"])
        assert sum(t["accept"] for t in r["rows"])==r["honest_accepts"]==4
        assert sum(not t["accept"] for t in r["rows"])==r["mutated_rejects"]==16
        for k in ("garble_ns","evaluate_ns","trace_evaluate_ns"):
            times=sorted(t[k] for t in r["rows"])
            assert times[0]>0 and r["median_"+k]==(times[9]+times[10])//2
        reports[arm]={k:r[k] for k in ("input_bits","output_bits","gates","nonfree_gates","ciphertext_bytes","median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns","peak_process_rss_bytes")}
    assert len(hashes)==40
    print(json.dumps({"schema":"pqgc01b-merkle-garbling-comparison/v23","trials":40,"honest_accepts":8,"mutated_rejects":32,"file_log_parity":True,"arms":reports,
          "scope":"Actual isolated non-root Merkle opening circuit with dynamic query index and root; those inputs need external statement binding. No full Flock verifier or PQ qualification."},indent=2))
if __name__=="__main__":
    main()
